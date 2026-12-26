//! Certificates, trust anchors and identities.
//!
//! - [`Certificate`]: one X.509 certificate (strict DER, parsed on
//!   construction), with a few read-only accessors.
//! - [`TrustStore`]: the certificates trusted to issue peer chains
//!   (PEM bundles, DER certificates).
//! - [`SharedTrustStore`]: anchors shared by configurations and replaceable
//!   while they serve (hot reload).
//! - [`Identity`]: a certificate chain and its private key, presented to the
//!   peer (server certificate, client certificate for mTLS), or a private key
//!   alone presented as a raw public key (RFC 7250). The key is held by
//!   `formats-store` / `crypto-core` structures that wipe it on release; it
//!   is never printed.
//! - [`RawPublicKey`]: a public key trusted as is (RFC 7250), without
//!   certificate.
//!
//! Parsing is `pki-x509`'s and `formats-store`'s: strict DER, strict PEM
//! (RFC 7468), PKCS#8 (encrypted with PBES2 only), PKCS#1 and SEC 1 keys; the
//! blacklist (CLAUDE.md §0.2) applies, a refused algorithm giving
//! [`ErrorKind::Prohibited`](crate::ErrorKind::Prohibited).
//!
//! Validation: this module's tests; `tests/loopback.rs`.

use crate::error::{Error, Facade, Result};
use crate::keys::{KeyPair, check_export_password};
use crypto_core::secret::SecretBytes;
use formats_store::key::{PrivateKey, PublicKey};
use pki_x509::X509;
use pki_x509::verify::TrustStore as CoreTrustStore;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tls_proto::sign::{CertifiedKey, LocalSigningKey};
use tls_proto::verify::SharedTrustStore as CoreSharedTrustStore;

/// An X.509 certificate (DER).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Certificate {
    /// Strict DER encoding, parsed successfully on construction.
    der: Arc<[u8]>,
}

impl core::fmt::Debug for Certificate {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Certificate")
            .field("subject", &self.subject())
            .finish_non_exhaustive()
    }
}

/// `SystemTime` of a certificate time.
fn system_time(t: formats_store::der::Time) -> SystemTime {
    let s = t.unix();
    let magnitude = Duration::from_secs(s.unsigned_abs());
    let shifted = if s >= 0 {
        SystemTime::UNIX_EPOCH.checked_add(magnitude)
    } else {
        SystemTime::UNIX_EPOCH.checked_sub(magnitude)
    };
    shifted.unwrap_or(SystemTime::UNIX_EPOCH)
}

impl Certificate {
    /// Certificate from its DER encoding.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput) for a
    /// malformed or non-DER certificate.
    pub fn from_der(der: impl Into<Vec<u8>>) -> Result<Self> {
        let x = X509::from_der(der.into()).facade()?;
        Ok(Self::from_x509(&x))
    }

    /// First certificate of a PEM text (`CERTIFICATE` block).
    ///
    /// # Errors
    ///
    /// No certificate block, invalid PEM or certificate.
    pub fn from_pem(pem: &[u8]) -> Result<Self> {
        Ok(Self::from_x509(&X509::from_pem(pem).facade()?))
    }

    /// All certificates of a PEM text, in order (chain or bundle). Blocks
    /// with other labels are skipped.
    ///
    /// # Errors
    ///
    /// Invalid PEM, or the first invalid certificate.
    pub fn all_from_pem(pem: &[u8]) -> Result<Vec<Self>> {
        Ok(X509::all_from_pem(pem)
            .facade()?
            .iter()
            .map(Self::from_x509)
            .collect())
    }

    /// Wraps an already parsed certificate.
    pub(crate) fn from_x509(x: &X509) -> Self {
        Self {
            der: Arc::from(x.der()),
        }
    }

    /// Wraps DER bytes that the core already parsed (peer chain).
    pub(crate) fn from_trusted_der(der: &[u8]) -> Self {
        Self {
            der: Arc::from(der),
        }
    }

    /// Owned `pki-x509` form.
    pub(crate) fn to_x509(&self) -> Result<X509> {
        X509::from_der(self.der.to_vec()).facade()
    }

    /// DER encoding.
    #[must_use]
    pub fn der(&self) -> &[u8] {
        &self.der
    }

    /// PEM encoding (`CERTIFICATE`).
    ///
    /// # Errors
    ///
    /// Encoding error (in practice none).
    pub fn to_pem(&self) -> Result<String> {
        self.to_x509()?.to_pem().facade()
    }

    /// Subject distinguished name in RFC 2253 form (`CN=…,O=…`); empty if it
    /// cannot be displayed.
    #[must_use]
    pub fn subject(&self) -> String {
        self.name_text(|c| c.subject.clone())
    }

    /// Issuer distinguished name in RFC 2253 form; empty if it cannot be
    /// displayed.
    #[must_use]
    pub fn issuer(&self) -> String {
        self.name_text(|c| c.issuer.clone())
    }

    /// Text form of one name of the certificate.
    fn name_text(
        &self,
        pick: impl for<'a> Fn(&pki_x509::Certificate<'a>) -> pki_x509::name::Name<'a>,
    ) -> String {
        pki_x509::Certificate::parse(&self.der)
            .ok()
            .and_then(|c| {
                pki_x509::display::name_print(&pick(&c), 0, pki_x509::display::flags::RFC2253).ok()
            })
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default()
    }

    /// Serial number, upper-case hexadecimal.
    #[must_use]
    pub fn serial_hex(&self) -> String {
        pki_x509::Certificate::parse(&self.der)
            .map(|c| c.serial_hex())
            .unwrap_or_default()
    }

    /// The subject public key, for example to verify a
    /// [`Signature`](crate::Signature) made by the certificate's holder
    /// (the certificate itself is not validated here: see
    /// [`CertificateChain::verify`](crate::CertificateChain::verify)).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput) for an
    /// unsupported key; [`ErrorKind::Prohibited`](crate::ErrorKind::Prohibited)
    /// for a refused algorithm.
    pub fn public_key(&self) -> Result<crate::PublicKey> {
        let cert = pki_x509::Certificate::parse(&self.der).facade()?;
        crate::PublicKey::from_der(cert.spki)
    }

    /// Start of the validity period.
    #[must_use]
    pub fn not_before(&self) -> SystemTime {
        pki_x509::Certificate::parse(&self.der)
            .map_or(SystemTime::UNIX_EPOCH, |c| system_time(c.not_before))
    }

    /// End of the validity period.
    #[must_use]
    pub fn not_after(&self) -> SystemTime {
        pki_x509::Certificate::parse(&self.der)
            .map_or(SystemTime::UNIX_EPOCH, |c| system_time(c.not_after))
    }
}

/// Certificates trusted to issue the peer's chain.
///
/// Cheap to clone (shared); fixed once given to a configuration. To replace
/// the anchors of running configurations, use [`SharedTrustStore`].
#[derive(Clone, Default)]
pub struct TrustStore {
    /// `pki-x509` store.
    store: Arc<CoreTrustStore>,
}

impl core::fmt::Debug for TrustStore {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TrustStore")
            .field("certificates", &self.len())
            .finish()
    }
}

impl TrustStore {
    /// Empty set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Anchors of a PEM bundle (every `CERTIFICATE` block).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput) for
    /// invalid PEM or certificates, or a bundle without any certificate.
    pub fn from_pem(pem: &[u8]) -> Result<Self> {
        let mut a = Self::new();
        a.add_pem(pem)?;
        Ok(a)
    }

    /// The distribution's trust anchors: the first readable bundle among
    /// [`Self::SYSTEM_BUNDLES`] (Fedora / RHEL, then Debian / Ubuntu).
    /// Certificates of the bundle that OpenTLS refuses (malformed, or of a
    /// prohibited algorithm) are left out: they are never trusted.
    ///
    /// ```no_run
    /// let anchors = opentls::TrustStore::system()?;
    /// assert!(!anchors.is_empty());
    /// # Ok::<(), opentls::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Io`](crate::ErrorKind::Io) if no bundle is readable;
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput) if the
    /// bundle holds no usable certificate.
    pub fn system() -> Result<Self> {
        let mut last = None;
        for path in Self::SYSTEM_BUNDLES {
            match std::fs::read(path) {
                Ok(pem) => return Self::from_bundle_lenient(&pem),
                Err(e) => last = Some(e),
            }
        }
        Err(last.map_or_else(|| Error::invalid("no system trust bundle"), Error::from))
    }

    /// Bundles read by [`Self::system`], in order.
    pub const SYSTEM_BUNDLES: [&'static str; 3] = [
        "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/certs/ca-certificates.crt",
    ];

    /// Anchors of `pem`, leaving out the certificates that cannot be
    /// parsed; error if none is left.
    fn from_bundle_lenient(text: &[u8]) -> Result<Self> {
        use formats_store::pem::{self, Label};
        let mut certs = Vec::new();
        for block in pem::iter(text) {
            let block = block.facade()?;
            if block.label() == Label::Certificate
                && let Ok(c) = block.decode_public().map(X509::from_der)
                && let Ok(c) = c
            {
                certs.push(c);
            }
        }
        if certs.is_empty() {
            return Err(Error::invalid("no usable certificate in the trust bundle"));
        }
        let mut anchors = Self::new();
        anchors.add_all(certs)?;
        Ok(anchors)
    }

    /// Anchors of a PEM bundle file.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Io`](crate::ErrorKind::Io) for an unreadable file;
    /// otherwise as [`Self::from_pem`].
    pub fn from_pem_file(path: impl AsRef<Path>) -> Result<Self> {
        Self::from_pem(&std::fs::read(path)?)
    }

    /// Adds the certificates of a PEM bundle; returns how many were added
    /// (duplicates are ignored).
    ///
    /// # Errors
    ///
    /// As [`Self::from_pem`]; nothing is added on error.
    pub fn add_pem(&mut self, pem: &[u8]) -> Result<usize> {
        let certs = X509::all_from_pem(pem).facade()?;
        if certs.is_empty() {
            return Err(Error::invalid("no certificate in the PEM bundle"));
        }
        self.add_all(certs)
    }

    /// Adds one certificate; `false` if it was already present.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput) if its
    /// subject name cannot be indexed.
    pub fn add(&mut self, certificate: &Certificate) -> Result<bool> {
        Ok(self.add_all(vec![certificate.to_x509()?])? == 1)
    }

    /// Adds `certs` atomically; returns how many were new.
    fn add_all(&mut self, certs: Vec<X509>) -> Result<usize> {
        let mut store = (*self.store).clone();
        let mut added = 0;
        for c in certs {
            if store.try_add(c).facade()? {
                added += 1;
            }
        }
        self.store = Arc::new(store);
        Ok(added)
    }

    /// Number of anchors.
    #[must_use]
    pub fn len(&self) -> usize {
        self.store.certificates().count()
    }

    /// No anchor?
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.store.certificates().next().is_none()
    }

    /// The anchors, in insertion order.
    #[must_use]
    pub fn certificates(&self) -> Vec<Certificate> {
        self.store
            .certificates()
            .map(Certificate::from_x509)
            .collect()
    }

    /// `pki-x509` store (shared).
    pub(crate) fn store(&self) -> &CoreTrustStore {
        &self.store
    }

    /// Owned `pki-x509` store (copied only if still shared).
    fn into_store(self) -> CoreTrustStore {
        Arc::try_unwrap(self.store).unwrap_or_else(|shared| (*shared).clone())
    }
}

/// Trust anchors that can be replaced while configurations use them (hot
/// reload of a CA bundle).
///
/// Give a clone to [`ClientConfigBuilder::shared_trust_anchors`](crate::ClientConfigBuilder::shared_trust_anchors)
/// or to [`ClientAuth::RequiredShared`](crate::ClientAuth::RequiredShared) /
/// [`ClientAuth::OptionalShared`](crate::ClientAuth::OptionalShared), then call
/// [`Self::replace`]: every verification that starts afterwards, in every
/// configuration sharing the anchors, uses the new set. Connections already
/// verified are not affected; a session (ticket) verified under replaced
/// anchors is not resumed (full handshake instead). Cheap to clone (all
/// clones share the same anchors).
#[derive(Clone)]
pub struct SharedTrustStore {
    /// Store of the TLS stack (its lock is never held during a
    /// verification).
    inner: Arc<CoreSharedTrustStore>,
}

impl core::fmt::Debug for SharedTrustStore {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SharedTrustStore")
            .field("certificates", &self.current().len())
            .field("generation", &self.inner.generation())
            .finish()
    }
}

impl SharedTrustStore {
    /// Shared anchors initialised to `anchors`.
    #[must_use]
    pub fn new(anchors: TrustStore) -> Self {
        Self {
            inner: Arc::new(CoreSharedTrustStore::new(anchors.into_store())),
        }
    }

    /// Replaces the anchors for every verification that starts from now on
    /// (an empty set refuses every peer until the next replacement).
    pub fn replace(&self, anchors: TrustStore) {
        self.inner.replace(anchors.into_store());
    }

    /// The current anchors (snapshot).
    #[must_use]
    pub fn current(&self) -> TrustStore {
        TrustStore {
            store: self.inner.snapshot(),
        }
    }

    /// Store of the TLS stack.
    pub(crate) fn shared(&self) -> Arc<CoreSharedTrustStore> {
        Arc::clone(&self.inner)
    }
}

/// Former name of [`TrustStore`].
#[deprecated(since = "0.1.0", note = "renamed `TrustStore`")]
pub type TrustAnchors = TrustStore;

/// Former name of [`SharedTrustStore`].
#[deprecated(since = "0.1.0", note = "renamed `SharedTrustStore`")]
pub type SharedTrustAnchors = SharedTrustStore;

/// A certificate chain and its private key.
///
/// Cheap to clone (shared); the private key is wiped when the last clone
/// is dropped, and is never printed.
#[derive(Clone)]
pub struct Identity {
    /// Chain and signing key, as the TLS stack uses them.
    pub(crate) certified: Arc<CertifiedKey>,
    /// The same private key, for signatures and encrypted exports.
    key: KeyPair,
}

impl core::fmt::Debug for Identity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Identity")
            .field("certificates", &self.certified.chain().len())
            .field("key", &"redacted")
            .finish()
    }
}

impl Identity {
    /// Identity from a PEM chain (end entity first, then intermediates) and
    /// an unencrypted PEM private key (`PRIVATE KEY`, `RSA PRIVATE KEY`,
    /// `EC PRIVATE KEY`).
    ///
    /// # Errors
    ///
    /// Invalid PEM, certificate or key; encrypted key (use
    /// [`Self::from_pem_with_password`]); key not matching the certificate
    /// or without a TLS signature scheme (among them the RSASSA-PKCS1-v1_5
    /// composite ML-DSA keys, `InvalidInput`); prohibited algorithm.
    pub fn from_pem(chain_pem: &[u8], key_pem: &[u8]) -> Result<Self> {
        Self::assemble(
            chain_from_pem(chain_pem)?,
            PrivateKey::from_pem(key_pem).facade()?,
        )
    }

    /// Like [`Self::from_pem`], also accepting an `ENCRYPTED PRIVATE KEY`
    /// (PKCS#8 encrypted with PBES2) decrypted with `password`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Decryption`](crate::ErrorKind::Decryption) for a wrong
    /// password; otherwise as [`Self::from_pem`].
    pub fn from_pem_with_password(
        chain_pem: &[u8],
        key_pem: &[u8],
        password: &[u8],
    ) -> Result<Self> {
        Self::assemble(
            chain_from_pem(chain_pem)?,
            PrivateKey::from_pem_with_password(key_pem, password).facade()?,
        )
    }

    /// Like [`Self::from_pem_with_password`] (or [`Self::from_pem`] without
    /// a password), reading both PEM files. The key file is read into
    /// memory that is wiped afterwards.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Io`](crate::ErrorKind::Io) for an unreadable file;
    /// otherwise as [`Self::from_pem_with_password`].
    pub fn from_pem_files(
        chain_path: impl AsRef<Path>,
        key_path: impl AsRef<Path>,
        password: Option<&[u8]>,
    ) -> Result<Self> {
        let chain = std::fs::read(chain_path)?;
        let key = SecretBytes::from_vec(std::fs::read(key_path)?);
        match password {
            Some(p) => Self::from_pem_with_password(&chain, key.expose_secret(), p),
            None => Self::from_pem(&chain, key.expose_secret()),
        }
    }

    /// Identity from DER certificates (end entity first) and an unencrypted
    /// PKCS#8 private key (DER `PrivateKeyInfo`).
    ///
    /// # Errors
    ///
    /// As [`Self::from_pem`].
    pub fn from_pkcs8_der(chain: &[Certificate], pkcs8_der: &[u8]) -> Result<Self> {
        Self::assemble(
            chain.iter().map(|c| c.der().to_vec()).collect(),
            PrivateKey::from_der(pkcs8_der).facade()?,
        )
    }

    /// Identity from DER certificates and a PBES2-encrypted PKCS#8 key (DER
    /// `EncryptedPrivateKeyInfo`).
    ///
    /// # Errors
    ///
    /// As [`Self::from_pem_with_password`].
    pub fn from_encrypted_pkcs8_der(
        chain: &[Certificate],
        encrypted_der: &[u8],
        password: &[u8],
    ) -> Result<Self> {
        Self::assemble(
            chain.iter().map(|c| c.der().to_vec()).collect(),
            PrivateKey::from_encrypted_der(encrypted_der, password).facade()?,
        )
    }

    /// Identity made of a private key alone (unencrypted PEM, as
    /// [`Self::from_pem`]), presented to the peer as a raw public key
    /// (RFC 7250): see [`ServerConfig::builder_raw_public_key`](crate::ServerConfig::builder_raw_public_key)
    /// and [`ClientConfigBuilder::client_identity`](crate::ClientConfigBuilder::client_identity).
    ///
    /// # Errors
    ///
    /// Invalid PEM or key; key without a TLS 1.3 signature scheme;
    /// prohibited algorithm.
    pub fn from_key_pem(key_pem: &[u8]) -> Result<Self> {
        Self::key_only(PrivateKey::from_pem(key_pem).facade()?)
    }

    /// Like [`Self::from_key_pem`], from an unencrypted PKCS#8 private key
    /// (DER `PrivateKeyInfo`).
    ///
    /// # Errors
    ///
    /// As [`Self::from_key_pem`].
    pub fn from_key_pkcs8_der(pkcs8_der: &[u8]) -> Result<Self> {
        Self::key_only(PrivateKey::from_der(pkcs8_der).facade()?)
    }

    /// Identity of `key` alone (raw public key).
    fn key_only(key: PrivateKey) -> Result<Self> {
        let (pair, signer) = signing_parts(key)?;
        let certified = CertifiedKey::raw_public_key(signer).facade()?;
        Ok(Self {
            certified: Arc::new(certified),
            key: pair,
        })
    }

    /// The identity's public key, as a peer trusting it as a raw public key
    /// would configure it.
    ///
    /// # Errors
    ///
    /// Unreadable public key (in practice none).
    pub fn raw_public_key(&self) -> Result<RawPublicKey> {
        RawPublicKey::from_der(self.certified.spki())
    }

    /// Sends `list`, a TLS-encoded `SignedCertificateTimestampList`
    /// (RFC 6962 §3.3, obtained from CT logs), to clients that request
    /// SCTs: in the end-entity certificate entry (TLS 1.3) or the
    /// `ServerHello` (TLS 1.2).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Config`](crate::ErrorKind::Config) for a malformed or
    /// empty list.
    pub fn with_signed_certificate_timestamps(self, list: &[u8]) -> Result<Self> {
        let certified = (*self.certified)
            .clone()
            .with_sct_list(list.to_vec(), tls_proto::sign::SctDelivery::default())
            .map_err(|e| Error::tls(e).into_config())?;
        Ok(Self {
            certified: Arc::new(certified),
            key: self.key,
        })
    }

    /// Does the identity hold a certificate chain (otherwise a key alone)?
    #[must_use]
    pub fn has_certificate(&self) -> bool {
        self.certified.has_certificate()
    }

    /// Binds `chain` and `key`. The TLS stack checks that the key is the
    /// end-entity certificate's (family and public value, as OpenSSL's
    /// `X509_check_private_key`): a mismatch is
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput).
    fn assemble(chain: Vec<Vec<u8>>, key: PrivateKey) -> Result<Self> {
        Self::assemble_with(chain, key, false)
    }

    /// [`Self::assemble`]; `experimental`: the key may be an experimental
    /// one (FN-DSA, decisions.md §1.36) already opted in by the caller.
    pub(crate) fn assemble_with(
        chain: Vec<Vec<u8>>,
        key: PrivateKey,
        experimental: bool,
    ) -> Result<Self> {
        if chain.is_empty() {
            return Err(Error::invalid("empty certificate chain"));
        }
        let (pair, signer) = signing_parts_with(key, experimental)?;
        let certified = CertifiedKey::new(chain, signer).facade()?;
        Ok(Self {
            certified: Arc::new(certified),
            key: pair,
        })
    }

    /// Identity from DER certificates (end entity first) and a key pair
    /// (for example a key generated with [`KeyPair::generate`] and
    /// certified since).
    ///
    /// # Errors
    ///
    /// Empty chain, invalid certificate, key not matching the end-entity
    /// certificate or without a TLS signature scheme.
    pub fn from_key_pair(chain: &[Certificate], key: &KeyPair) -> Result<Self> {
        // A key pair holding an experimental key was opted in when created
        // (`opentls::experimental::fn_dsa`).
        Self::assemble_with(
            chain.iter().map(|c| c.der().to_vec()).collect(),
            duplicate(key.core()?)?,
            true,
        )
    }

    /// Identity from a PKCS#12 file (DER) protected by `password`: one
    /// private key, its certificate and the other certificates of the file
    /// as the chain (file order). Only modern PKCS#12 is read (PBES2 with
    /// AES, PBMAC1 or HMAC-SHA-2 integrity); a file without integrity
    /// protection is refused.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Decryption`](crate::ErrorKind::Decryption) for a wrong
    /// password or a tampered file;
    /// [`ErrorKind::Prohibited`](crate::ErrorKind::Prohibited) for legacy
    /// protection (3DES, RC2, SHA-1 MAC…);
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput) for a
    /// malformed file, a file without exactly one private key, or without
    /// the key's certificate.
    pub fn from_pkcs12(der: &[u8], password: &[u8]) -> Result<Self> {
        let p12 = formats_store::pkcs12::parse(der, password, &Default::default()).facade()?;
        let mut keys = p12.keys.into_iter();
        let (Some(entry), None) = (keys.next(), keys.next()) else {
            return Err(Error::invalid(
                "the PKCS#12 file must hold exactly one private key",
            ));
        };
        let spki = entry.key.public_key().to_der().facade()?;
        let is_end_entity =
            |der: &[u8]| pki_x509::Certificate::parse(der).is_ok_and(|c| c.spki == spki.as_slice());
        let (end_entity, others): (Vec<_>, Vec<_>) = p12
            .certs
            .into_iter()
            .map(|c| c.der)
            .partition(|der| is_end_entity(der));
        let mut chain = end_entity;
        if chain.is_empty() {
            return Err(Error::invalid(
                "no certificate of the PKCS#12 file matches its key",
            ));
        }
        chain.truncate(1);
        chain.extend(others);
        Self::assemble(chain, entry.key)
    }

    /// The private key as an `ENCRYPTED PRIVATE KEY` PEM (PBES2, as
    /// [`KeyPair::to_encrypted_pkcs8_pem`]); the chain is available from
    /// [`Self::certificates`].
    ///
    /// # Errors
    ///
    /// As [`KeyPair::to_encrypted_pkcs8_pem`].
    pub fn to_encrypted_pkcs8_pem(&self, password: &[u8]) -> Result<String> {
        self.key.to_encrypted_pkcs8_pem(password)
    }

    /// The identity as a PKCS#12 file (DER) protected by `password`: key
    /// and certificates encrypted with PBES2 (PBKDF2-HMAC-SHA-256, 600,000
    /// iterations, AES-256-CBC), PBMAC1 integrity (RFC 9579), the key and
    /// its certificate linked by `localKeyID`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput) for an
    /// empty password or an identity without certificate (raw public key);
    /// [`ErrorKind::Crypto`](crate::ErrorKind::Crypto) if the random
    /// generator is unavailable.
    pub fn to_pkcs12(&self, password: &[u8]) -> Result<Vec<u8>> {
        self.pkcs12_with(
            password,
            &formats_store::pkcs12::ExportParams::recommended(),
        )
    }

    /// PKCS#12 with `params`.
    pub(crate) fn pkcs12_with(
        &self,
        password: &[u8],
        params: &formats_store::pkcs12::ExportParams,
    ) -> Result<Vec<u8>> {
        check_export_password(password)?;
        let chain = self.certified.chain();
        let Some((end_entity, rest)) = chain.split_first() else {
            return Err(Error::invalid("the identity has no certificate"));
        };
        let rest: Vec<&[u8]> = rest.iter().map(Vec::as_slice).collect();
        let p12 = formats_store::pkcs12::export(
            Some(self.key.core()?),
            Some(end_entity),
            &rest,
            None,
            password,
            params,
        )
        .facade()?;
        // The file is encrypted: it is no longer a secret.
        Ok(p12.expose_secret().to_vec())
    }

    /// The private key (signatures).
    pub(crate) fn key_pair(&self) -> &KeyPair {
        &self.key
    }

    /// The same identity with the TLS stack's chain and key replaced by
    /// `certified` (same end-entity key: delegated credentials, SCTs).
    pub(crate) fn with_certified(&self, certified: CertifiedKey) -> Self {
        Self {
            certified: Arc::new(certified),
            key: self.key.clone(),
        }
    }

    /// The certificate chain, end entity first.
    #[must_use]
    pub fn certificates(&self) -> Vec<Certificate> {
        self.certified
            .chain()
            .iter()
            .map(|d| Certificate::from_trusted_der(d))
            .collect()
    }
}

/// A public key trusted as is, without certificate (raw public key,
/// RFC 7250): a DER `SubjectPublicKeyInfo`, kept in canonical form.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct RawPublicKey {
    /// Canonical DER `SubjectPublicKeyInfo`.
    der: Arc<[u8]>,
}

impl core::fmt::Debug for RawPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RawPublicKey")
            .field("len", &self.der.len())
            .finish_non_exhaustive()
    }
}

impl RawPublicKey {
    /// Key from its DER `SubjectPublicKeyInfo` (strict DER).
    ///
    /// # Errors
    ///
    /// Malformed or unsupported key; prohibited algorithm.
    pub fn from_der(der: &[u8]) -> Result<Self> {
        Self::from_key(&PublicKey::from_der(der).facade()?)
    }

    /// Key from a PEM `PUBLIC KEY` block (RFC 7468).
    ///
    /// # Errors
    ///
    /// Invalid PEM; otherwise as [`Self::from_der`].
    pub fn from_pem(pem: &[u8]) -> Result<Self> {
        Self::from_key(&PublicKey::from_pem(pem).facade()?)
    }

    /// Canonical form of `key`.
    fn from_key(key: &PublicKey) -> Result<Self> {
        Ok(Self {
            der: key.to_der().facade()?.into(),
        })
    }

    /// Canonical DER `SubjectPublicKeyInfo`.
    #[must_use]
    pub fn der(&self) -> &[u8] {
        &self.der
    }

    /// PEM `PUBLIC KEY` block.
    ///
    /// # Errors
    ///
    /// Encoding error (in practice none).
    pub fn to_pem(&self) -> Result<String> {
        PublicKey::from_der(&self.der).facade()?.to_pem().facade()
    }
}

/// Splits `key` into the façade's key pair and the TLS stack's signing
/// key, each holding its own copy of the private key (both wiped on
/// release; the copy goes through protected memory only).
fn signing_parts(key: PrivateKey) -> Result<(KeyPair, Arc<LocalSigningKey>)> {
    signing_parts_with(key, false)
}

/// [`signing_parts`]; `experimental`: accept an experimental key (FN-DSA,
/// decisions.md §1.36) the caller already opted in.
fn signing_parts_with(
    key: PrivateKey,
    experimental: bool,
) -> Result<(KeyPair, Arc<LocalSigningKey>)> {
    refuse_pkcs1_v15_composite(&key)?;
    let copy = duplicate(&key)?;
    let pair = if experimental {
        KeyPair::from_core_experimental(copy)?
    } else {
        KeyPair::from_core(copy)?
    };
    let signer = LocalSigningKey::new(key).facade()?;
    Ok((pair, Arc::new(signer)))
}

/// Refuses the RSASSA-PKCS1-v1_5 composite ML-DSA variants (RFC 10073
/// `.38`, `.42`, `.44`) as TLS identity keys: draft-ietf-tls-composite-mldsa
/// §5 gives them no `CertificateVerify` scheme (their certificates and
/// signatures outside TLS stay usable).
fn refuse_pkcs1_v15_composite(key: &PrivateKey) -> Result<()> {
    use crypto_core::pqc::CompositeMlDsaParams as P;
    if let PrivateKey::CompositeMlDsa(k) = key
        && matches!(
            k.params(),
            P::MlDsa44Rsa2048Pkcs15 | P::MlDsa65Rsa3072Pkcs15 | P::MlDsa65Rsa4096Pkcs15
        )
    {
        return Err(Error::invalid(
            "RSASSA-PKCS1-v1_5 composite ML-DSA keys cannot sign a TLS CertificateVerify",
        ));
    }
    Ok(())
}

/// Copy of `key` through its PKCS#8 encoding (protected memory).
pub(crate) fn duplicate(key: &PrivateKey) -> Result<PrivateKey> {
    let der = key.to_der().facade()?;
    PrivateKey::from_der(der.expose_secret()).facade()
}

/// DER certificates of a PEM chain.
fn chain_from_pem(pem: &[u8]) -> Result<Vec<Vec<u8>>> {
    let certs = X509::all_from_pem(pem).facade()?;
    if certs.is_empty() {
        return Err(Error::invalid("no certificate in the PEM chain"));
    }
    Ok(certs.into_iter().map(|c| c.der().to_vec()).collect())
}
