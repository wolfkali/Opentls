//! Key pairs and public keys (`docs/specs/opentls-api.md` §6.1).
//!
//! - [`KeyPair`]: a private signing key, generated for a
//!   [`SecurityProfile`] or imported (PEM, PKCS#8, PBES2-encrypted PKCS#8).
//!   It leaves the process only encrypted (PBES2 PKCS#8): there is no
//!   plaintext export.
//! - [`PublicKey`]: a public key (`SubjectPublicKeyInfo`).
//! - FN-DSA (Falcon) keys, which have no standard container yet (no OID
//!   assigned): imported from their raw encoding
//!   ([`KeyPair::from_raw_private_key`], [`PublicKey::from_raw`]), used to
//!   sign and verify, never exported in plaintext (decisions.md §1.35).
//!
//! The keys are `formats-store` / `crypto-core` structures that wipe their
//! secrets on release; nothing here prints key material.
//!
//! Validation: this module's tests; `sign.rs` (signatures with these keys).

use crate::error::{Error, Facade, Result};
use crate::profile::SecurityProfile;
use crypto_core::ec::EcCurve;
use crypto_core::pqc::{FnDsaParams, FnDsaPrivateKey, FnDsaPublicKey, MlDsaParams};
use formats_store::key::{KeySpec, PrivateKey as CorePrivateKey, PublicKey as CorePublicKey};
use formats_store::pkcs5::Pbes2Params;
use formats_store::signature::SignatureAlgorithm;
use std::sync::Arc;

/// A private signing key and its public key.
///
/// Cheap to clone (shared); the private key is wiped when the last clone is
/// dropped, and is never printed. The only export is encrypted
/// ([`Self::to_encrypted_pkcs8_pem`], [`Self::to_encrypted_pkcs8_der`]).
///
/// ```
/// use opentls::{KeyPair, SecurityProfile};
///
/// let key = KeyPair::generate(SecurityProfile::Standard)?;
/// assert_eq!(key.profile(), Some(SecurityProfile::Standard));
/// let public = key.public_key();
/// assert!(public.to_pem()?.starts_with("-----BEGIN PUBLIC KEY-----"));
/// # Ok::<(), opentls::Error>(())
/// ```
#[derive(Clone)]
pub struct KeyPair {
    /// Private key (`crypto-core` types, wiped on release).
    key: Arc<PrivateMaterial>,
}

/// Private key of a [`KeyPair`]. Always held in an `Arc` (never moved
/// around by value), so the variants' sizes do not matter.
#[allow(clippy::large_enum_variant)]
pub(crate) enum PrivateMaterial {
    /// A key of `formats-store` (PKCS#8 forms).
    Core(CorePrivateKey),
    /// FN-DSA (no PKCS#8 form yet).
    FnDsa(FnDsaPrivateKey),
}

impl core::fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KeyPair")
            .field("profile", &self.profile())
            .field("key", &"redacted")
            .finish()
    }
}

/// Smallest password accepted for an export (bytes): an empty password
/// would leave the key practically unprotected.
const MIN_EXPORT_PASSWORD: usize = 1;

impl KeyPair {
    /// New private key for `profile`: ECDSA P-256 (`Standard`), ML-DSA-65
    /// (`PostQuantumHybrid`), ML-DSA-87 (`SovereignPqc`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Crypto`](crate::ErrorKind::Crypto) if the random
    /// generator is unavailable.
    pub fn generate(profile: SecurityProfile) -> Result<Self> {
        let spec = match profile {
            SecurityProfile::Standard => KeySpec::Ec(EcCurve::P256),
            SecurityProfile::PostQuantumHybrid => KeySpec::MlDsa(MlDsaParams::MlDsa65),
            SecurityProfile::SovereignPqc => KeySpec::MlDsa(MlDsaParams::MlDsa87),
        };
        Self::from_core(CorePrivateKey::generate(spec).facade()?)
    }

    /// Key from a PEM text: `PRIVATE KEY` (PKCS#8), `RSA PRIVATE KEY`,
    /// `EC PRIVATE KEY`, or `ENCRYPTED PRIVATE KEY` (PBES2) when `password`
    /// is given.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Decryption`](crate::ErrorKind::Decryption) for a wrong
    /// password; [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput)
    /// for invalid PEM, an encrypted key without password, or a key that
    /// cannot sign (X25519, ML-KEM…);
    /// [`ErrorKind::Prohibited`](crate::ErrorKind::Prohibited) for a
    /// refused algorithm or encryption scheme.
    pub fn from_pem(text: &[u8], password: Option<&[u8]>) -> Result<Self> {
        let key = match password {
            Some(p) => CorePrivateKey::from_pem_with_password(text, p),
            None => CorePrivateKey::from_pem(text),
        };
        Self::from_core(key.facade()?)
    }

    /// Key from an unencrypted PKCS#8 `PrivateKeyInfo` (DER).
    ///
    /// # Errors
    ///
    /// As [`Self::from_pem`].
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self> {
        Self::from_core(CorePrivateKey::from_der(der).facade()?)
    }

    /// Key from a PBES2-encrypted PKCS#8 `EncryptedPrivateKeyInfo` (DER).
    ///
    /// # Errors
    ///
    /// As [`Self::from_pem`].
    pub fn from_encrypted_pkcs8_der(der: &[u8], password: &[u8]) -> Result<Self> {
        Self::from_core(CorePrivateKey::from_encrypted_der(der, password).facade()?)
    }

    /// Key from a raw private key encoding, for algorithms that have no
    /// standard container: today FN-DSA-512 and FN-DSA-1024 (Falcon round
    /// 3 encoding, recognised by its header byte and size; FIPS 206 assigns
    /// no OID yet). Such a key signs ([`Signer`](crate::Signer)) but cannot
    /// be exported, certified nor used in TLS; it belongs to no profile.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput) for an
    /// encoding of no supported algorithm or a malformed key.
    pub fn from_raw_private_key(bytes: &[u8]) -> Result<Self> {
        let params = [FnDsaParams::FnDsa512, FnDsaParams::FnDsa1024]
            .into_iter()
            .find(|p| p.sk_len() == bytes.len())
            .ok_or_else(|| Error::invalid("unknown raw private key encoding"))?;
        let key = FnDsaPrivateKey::from_bytes(params, bytes)
            .map_err(|_| Error::invalid("malformed FN-DSA private key"))?;
        Ok(Self {
            key: Arc::new(PrivateMaterial::FnDsa(key)),
        })
    }

    /// `ENCRYPTED PRIVATE KEY` PEM: PKCS#8 encrypted with PBES2
    /// (PBKDF2-HMAC-SHA-256, 600,000 iterations, AES-256-CBC as
    /// decisions.md §1.10 and §1.12 allow). This is the only way a private
    /// key leaves the process.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput) for an
    /// empty password or a key without PKCS#8 form (FN-DSA);
    /// [`ErrorKind::Crypto`](crate::ErrorKind::Crypto) if the random
    /// generator is unavailable.
    pub fn to_encrypted_pkcs8_pem(&self, password: &[u8]) -> Result<String> {
        self.encrypted_pem(password, &Pbes2Params::recommended())
    }

    /// DER form of [`Self::to_encrypted_pkcs8_pem`]
    /// (`EncryptedPrivateKeyInfo`).
    ///
    /// # Errors
    ///
    /// As [`Self::to_encrypted_pkcs8_pem`].
    pub fn to_encrypted_pkcs8_der(&self, password: &[u8]) -> Result<Vec<u8>> {
        self.encrypted_der(password, &Pbes2Params::recommended())
    }

    /// The public key.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        match &*self.key {
            PrivateMaterial::Core(k) => PublicKey::from_core(k.public_key()),
            PrivateMaterial::FnDsa(k) => PublicKey::from_fn_dsa(k.public_key().clone()),
        }
    }

    /// The profile whose algorithm this key uses (`None` for keys of other
    /// algorithms, for example imported RSA or Ed25519 keys).
    #[must_use]
    pub fn profile(&self) -> Option<SecurityProfile> {
        match &*self.key {
            PrivateMaterial::Core(k) => profile_of(&k.public_key()),
            PrivateMaterial::FnDsa(_) => None,
        }
    }

    /// Wraps a core key; refuses keys that cannot sign (and stateful
    /// hash-based keys, which `formats-store` never yields: §1.35).
    pub(crate) fn from_core(key: CorePrivateKey) -> Result<Self> {
        refuse_experimental(&key.public_key())?;
        Self::from_core_experimental(key)
    }

    /// [`Self::from_core`] also accepting an experimental key (FN-DSA with
    /// provisional OIDs, decisions.md §1.36): only for the opt-in paths
    /// (`opentls::experimental::fn_dsa`).
    pub(crate) fn from_core_experimental(key: CorePrivateKey) -> Result<Self> {
        if SignatureAlgorithm::default_for(&key.public_key()).is_err() {
            return Err(Error::invalid("the key cannot sign"));
        }
        Ok(Self {
            key: Arc::new(PrivateMaterial::Core(key)),
        })
    }

    /// The core key (shared by identities, CSR signing…);
    /// `InvalidInput` for a key without standard form (FN-DSA).
    pub(crate) fn core(&self) -> Result<&CorePrivateKey> {
        match &*self.key {
            PrivateMaterial::Core(k) => Ok(k),
            PrivateMaterial::FnDsa(_) => Err(Error::invalid(
                "an FN-DSA key has no PKCS#8 / X.509 form (no OID assigned yet)",
            )),
        }
    }

    /// The private key material (signing).
    pub(crate) fn material(&self) -> &PrivateMaterial {
        &self.key
    }

    /// Encrypted DER with `params`.
    fn encrypted_der(&self, password: &[u8], params: &Pbes2Params) -> Result<Vec<u8>> {
        check_export_password(password)?;
        self.core()?.to_encrypted_der(password, params).facade()
    }

    /// Encrypted PEM with `params`.
    pub(crate) fn encrypted_pem(&self, password: &[u8], params: &Pbes2Params) -> Result<String> {
        check_export_password(password)?;
        let pem = self.core()?.to_encrypted_pem(password, params).facade()?;
        // A PEM block is ASCII; the encrypted key is not a secret.
        String::from_utf8(pem.expose_secret().to_vec())
            .map_err(|_| Error::invalid("PEM encoding is not ASCII"))
    }
}

/// Refuses an experimental key (FN-DSA with provisional private OIDs,
/// decisions.md §1.36) outside the opt-in paths.
pub(crate) fn refuse_experimental(key: &CorePublicKey) -> Result<()> {
    if formats_store::experimental::is_experimental_key(key) {
        return Err(Error::invalid(
            "experimental algorithm with provisional, non-interoperable identifiers \
             (FN-DSA): use opentls::experimental::fn_dsa",
        ));
    }
    Ok(())
}

/// Refuses an empty export password.
pub(crate) fn check_export_password(password: &[u8]) -> Result<()> {
    if password.len() < MIN_EXPORT_PASSWORD {
        return Err(Error::invalid("an export password is required"));
    }
    Ok(())
}

/// Profile matching the algorithm of `key`.
fn profile_of(key: &CorePublicKey) -> Option<SecurityProfile> {
    match key {
        CorePublicKey::Ec(k) if k.curve() == EcCurve::P256 => Some(SecurityProfile::Standard),
        CorePublicKey::MlDsa(k) => match k.params() {
            MlDsaParams::MlDsa65 => Some(SecurityProfile::PostQuantumHybrid),
            MlDsaParams::MlDsa87 => Some(SecurityProfile::SovereignPqc),
            MlDsaParams::MlDsa44 => None,
        },
        _ => None,
    }
}

/// A public key (DER `SubjectPublicKeyInfo`, kept in canonical form), or
/// the raw encoding of a key that has no `SubjectPublicKeyInfo` yet
/// (FN-DSA: [`Self::from_raw`], [`Self::to_raw`]).
///
/// ```
/// use opentls::{KeyPair, PublicKey, SecurityProfile};
///
/// let key = KeyPair::generate(SecurityProfile::Standard)?;
/// let pem = key.public_key().to_pem()?;
/// let back = PublicKey::from_pem(pem.as_bytes())?;
/// assert_eq!(back, key.public_key());
/// # Ok::<(), opentls::Error>(())
/// ```
#[derive(Clone)]
pub struct PublicKey {
    /// Canonical DER `SubjectPublicKeyInfo`, or the raw FN-DSA encoding
    /// (first byte `0x09` / `0x0A`, never a DER `SEQUENCE`): the identity
    /// compared by `Eq` / `Hash`.
    der: Arc<[u8]>,
    /// Parsed key.
    key: Arc<PublicMaterial>,
}

/// Public key of a [`PublicKey`].
pub(crate) enum PublicMaterial {
    /// A key of `formats-store` (SubjectPublicKeyInfo).
    Core(CorePublicKey),
    /// FN-DSA (no SubjectPublicKeyInfo yet).
    FnDsa(FnDsaPublicKey),
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.der == other.der
    }
}

impl Eq for PublicKey {}

impl core::hash::Hash for PublicKey {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.der.hash(state);
    }
}

impl core::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PublicKey")
            .field("profile", &self.profile())
            .field("len", &self.der.len())
            .finish_non_exhaustive()
    }
}

impl PublicKey {
    /// Key from its DER `SubjectPublicKeyInfo` (strict DER).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput) for a
    /// malformed or unsupported key;
    /// [`ErrorKind::Prohibited`](crate::ErrorKind::Prohibited) for a
    /// refused algorithm.
    pub fn from_der(der: &[u8]) -> Result<Self> {
        let key = CorePublicKey::from_der(der).facade()?;
        refuse_experimental(&key)?;
        Ok(Self::from_core(key))
    }

    /// Key from a PEM `PUBLIC KEY` block (RFC 7468).
    ///
    /// # Errors
    ///
    /// Invalid PEM; otherwise as [`Self::from_der`].
    pub fn from_pem(text: &[u8]) -> Result<Self> {
        let key = CorePublicKey::from_pem(text).facade()?;
        refuse_experimental(&key)?;
        Ok(Self::from_core(key))
    }

    /// FN-DSA public key from its raw encoding (Falcon round 3: header
    /// byte `0x09` or `0x0A`, then the packed `h`; 897 or 1793 bytes),
    /// since FIPS 206 assigns no OID yet. It verifies signatures of
    /// [`KeyPair::from_raw_private_key`] keys.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput) for an
    /// encoding of no supported algorithm or a malformed key.
    pub fn from_raw(bytes: &[u8]) -> Result<Self> {
        let params = [FnDsaParams::FnDsa512, FnDsaParams::FnDsa1024]
            .into_iter()
            .find(|p| p.pk_len() == bytes.len())
            .ok_or_else(|| Error::invalid("unknown raw public key encoding"))?;
        let key = FnDsaPublicKey::from_bytes(params, bytes)
            .map_err(|_| Error::invalid("malformed FN-DSA public key"))?;
        Ok(Self::from_fn_dsa(key))
    }

    /// Raw encoding of a key that has no `SubjectPublicKeyInfo` (FN-DSA);
    /// `None` for the other keys (use [`Self::to_der`]).
    #[must_use]
    pub fn to_raw(&self) -> Option<Vec<u8>> {
        match &*self.key {
            PublicMaterial::FnDsa(k) => Some(k.as_bytes().to_vec()),
            PublicMaterial::Core(_) => None,
        }
    }

    /// Canonical DER `SubjectPublicKeyInfo`. Empty for a key that has none
    /// (FN-DSA, see [`Self::to_raw`]).
    #[must_use]
    pub fn to_der(&self) -> Vec<u8> {
        match &*self.key {
            PublicMaterial::Core(_) => self.der.to_vec(),
            PublicMaterial::FnDsa(_) => Vec::new(),
        }
    }

    /// PEM `PUBLIC KEY` block.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput) for a
    /// key without `SubjectPublicKeyInfo` (FN-DSA).
    pub fn to_pem(&self) -> Result<String> {
        match &*self.key {
            PublicMaterial::Core(k) => k.to_pem().facade(),
            PublicMaterial::FnDsa(_) => Err(Error::invalid(
                "an FN-DSA key has no SubjectPublicKeyInfo (no OID assigned yet)",
            )),
        }
    }

    /// The profile whose algorithm this key uses, when there is one.
    #[must_use]
    pub fn profile(&self) -> Option<SecurityProfile> {
        match &*self.key {
            PublicMaterial::Core(k) => profile_of(k),
            PublicMaterial::FnDsa(_) => None,
        }
    }

    /// Wraps a core key. Its canonical encoding cannot fail for a key the
    /// core parsed or derived; if it ever did, the key compares by an empty
    /// encoding and every verification with it fails.
    pub(crate) fn from_core(key: CorePublicKey) -> Self {
        let der: Arc<[u8]> = key
            .to_der()
            .map(Arc::from)
            .unwrap_or_else(|_| Arc::from([]));
        Self {
            der,
            key: Arc::new(PublicMaterial::Core(key)),
        }
    }

    /// Wraps an FN-DSA key.
    fn from_fn_dsa(key: FnDsaPublicKey) -> Self {
        Self {
            der: Arc::from(key.as_bytes()),
            key: Arc::new(PublicMaterial::FnDsa(key)),
        }
    }

    /// The key material (verification).
    pub(crate) fn material(&self) -> &PublicMaterial {
        &self.key
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ErrorKind;
    use formats_store::pkcs5::{Kdf, Prf};

    /// Cheap PBES2 parameters for tests (the default costs 600,000
    /// iterations).
    fn fast() -> Pbes2Params {
        Pbes2Params {
            kdf: Kdf::Pbkdf2 {
                prf: Prf::HmacSha256,
                iterations: 2,
            },
            ..Pbes2Params::recommended()
        }
    }

    #[test]
    fn generate_per_profile() {
        for profile in [
            SecurityProfile::Standard,
            SecurityProfile::PostQuantumHybrid,
            SecurityProfile::SovereignPqc,
        ] {
            let k = KeyPair::generate(profile).unwrap();
            assert_eq!(k.profile(), Some(profile));
            assert_eq!(k.public_key().profile(), Some(profile));
            let dbg = format!("{k:?}");
            assert!(dbg.contains("redacted"), "{dbg}");
        }
    }

    #[test]
    fn encrypted_round_trip_and_wrong_password() {
        let k = KeyPair::generate(SecurityProfile::Standard).unwrap();
        let pem = k.encrypted_pem(b"pw", &fast()).unwrap();
        assert!(pem.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----"));
        let back = KeyPair::from_pem(pem.as_bytes(), Some(b"pw")).unwrap();
        assert_eq!(back.public_key(), k.public_key());
        let err = KeyPair::from_pem(pem.as_bytes(), Some(b"bad")).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Decryption);
        assert!(KeyPair::from_pem(pem.as_bytes(), None).is_err());
        let der = k.encrypted_der(b"pw", &fast()).unwrap();
        let back = KeyPair::from_encrypted_pkcs8_der(&der, b"pw").unwrap();
        assert_eq!(back.public_key(), k.public_key());
        assert_eq!(
            KeyPair::from_encrypted_pkcs8_der(&der, b"x")
                .unwrap_err()
                .kind(),
            ErrorKind::Decryption
        );
    }

    #[test]
    fn empty_export_password_is_refused() {
        let k = KeyPair::generate(SecurityProfile::Standard).unwrap();
        assert_eq!(
            k.to_encrypted_pkcs8_pem(b"").unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            k.to_encrypted_pkcs8_der(b"").unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
    }

    #[test]
    fn default_export_parameters() {
        let k = KeyPair::generate(SecurityProfile::Standard).unwrap();
        let der = k.to_encrypted_pkcs8_der(b"pw").unwrap();
        let back = KeyPair::from_encrypted_pkcs8_der(&der, b"pw").unwrap();
        assert_eq!(back.public_key(), k.public_key());
    }

    #[test]
    fn plaintext_import_and_refusals() {
        let core = CorePrivateKey::generate(KeySpec::Ed25519).unwrap();
        let der = core.to_der().unwrap();
        let k = KeyPair::from_pkcs8_der(der.expose_secret()).unwrap();
        assert_eq!(k.profile(), None);
        let pem = core.to_pem().unwrap();
        assert!(KeyPair::from_pem(pem.expose_secret(), None).is_ok());
        // A key that cannot sign.
        let kem = CorePrivateKey::generate(KeySpec::X25519).unwrap();
        let der = kem.to_der().unwrap();
        assert_eq!(
            KeyPair::from_pkcs8_der(der.expose_secret())
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
        assert!(KeyPair::from_pkcs8_der(b"\x30\x00").is_err());
    }

    #[test]
    fn public_key_round_trip() {
        let k = KeyPair::generate(SecurityProfile::PostQuantumHybrid).unwrap();
        let p = k.public_key();
        assert_eq!(PublicKey::from_der(&p.to_der()).unwrap(), p);
        assert_eq!(
            PublicKey::from_pem(p.to_pem().unwrap().as_bytes()).unwrap(),
            p
        );
        assert!(PublicKey::from_der(&p.to_der()[1..]).is_err());
        let other = KeyPair::generate(SecurityProfile::PostQuantumHybrid).unwrap();
        assert_ne!(other.public_key(), p);
    }
}
