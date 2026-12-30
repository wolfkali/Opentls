//! Key encapsulation (`docs/specs/opentls-api.md` §6.2.1, decisions.md
//! §1.34 and §1.35).
//!
//! - [`DecapsulationKey`]: a KEM private key. Generated for a
//!   [`SecurityProfile`] (ML-KEM) or for an explicit [`KemAlgorithm`]
//!   (ML-KEM, HQC, Classic McEliece), imported from its raw encoding or
//!   (ML-KEM) from PKCS#8. It leaves the process only protected by a
//!   password ([`DecapsulationKey::to_protected`], envelope kind
//!   [`EnvelopeKind::ProtectedKemKey`]): there is no plaintext export.
//! - [`EncapsulationKey`]: the public key, imported and exported as its raw
//!   encoding (HQC and Classic McEliece have no standard key format).
//!
//! **Classic McEliece: not for new applications.** The German BSI has
//! advised against it for new developments since 1 October 2026, after new
//! key-recovery estimates below the claimed security levels (no practical
//! attack is known): see [`KemAlgorithm`]. Prefer ML-KEM.
//!
//! No standard TLS group uses HQC or Classic McEliece (§1.35). The primitives are
//! `crypto-core`'s (`pqc::mlkem`, `pqc::hqc`, `pqc::mceliece`); keys live in
//! protected memory and are wiped on release; shared secrets are returned
//! as [`Secret`].
//!
//! Validation: this module's tests (round trips per algorithm, protected
//! export, refusals) and the documentation test of [`DecapsulationKey`].

use crate::envelope::{Algorithm, Argon2Cost, Envelope, EnvelopeKind, NONCE_LEN, prefix_of};
use crate::error::{Error, ErrorKind, Facade, Result};
use crate::keys::check_export_password;
use crate::profile::SecurityProfile;
use crate::seal::{SALT_LEN, Secret, argon2id, decryption_failed, open_aead, random, seal_aead};
use crypto_core::pqc::{
    HqcDecapsKey, HqcEncapsKey, HqcParams, McElieceDecapsKey, McElieceEncapsKey, McElieceParams,
    MlKemDecapsKey, MlKemEncapsKey, MlKemParams,
};
use crypto_core::secret::SecretBytes;
use formats_store::key::PrivateKey as CorePrivateKey;
use std::sync::Arc;

/// A key encapsulation mechanism and its parameter set.
///
/// HQC and Classic McEliece are chosen explicitly by programs that want a
/// KEM based on another hard problem than ML-KEM's lattices; no
/// [`SecurityProfile`] selects them. Their keys and ciphertexts have no
/// standard container, so importing raw bytes needs the algorithm.
///
/// # Classic McEliece: security warning
///
/// Since 1 October 2026 the German BSI advises against Classic McEliece in
/// new developments and prefers FrodoKEM and ML-KEM
/// (<https://www.bsi.bund.de/DE/Service-Navi/Presse/Alle-Meldungen-News/Meldungen/2026/Classic-McEliece_261001.html>).
/// Preprints of 2026 estimate key recovery below the claimed level of every
/// set (<https://eprint.iacr.org/2026/1786>,
/// <https://eprint.iacr.org/2026/1984>); the estimates rest on heuristic
/// assumptions and no practical attack is known. Prefer
/// [`KemAlgorithm::MlKem768`] or [`KemAlgorithm::MlKem1024`]; if a protocol
/// requires Classic McEliece, combine its secret with that of a classical
/// key agreement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KemAlgorithm {
    /// ML-KEM-512 (FIPS 203, category 1).
    MlKem512,
    /// ML-KEM-768 (FIPS 203, category 3).
    MlKem768,
    /// ML-KEM-1024 (FIPS 203, category 5).
    MlKem1024,
    /// HQC-1 (HQC specification v5.1, category 1).
    Hqc1,
    /// HQC-3 (category 3).
    Hqc3,
    /// HQC-5 (category 5).
    Hqc5,
    /// Classic McEliece `mceliece348864` (round-4 specification).
    McEliece348864,
    /// `mceliece348864f`.
    McEliece348864f,
    /// `mceliece460896`.
    McEliece460896,
    /// `mceliece460896f`.
    McEliece460896f,
    /// `mceliece6688128`.
    McEliece6688128,
    /// `mceliece6688128f`.
    McEliece6688128f,
    /// `mceliece6960119`.
    McEliece6960119,
    /// `mceliece6960119f`.
    McEliece6960119f,
    /// `mceliece8192128`.
    McEliece8192128,
    /// `mceliece8192128f`.
    McEliece8192128f,
}

/// Parameter set of the core primitive.
#[derive(Clone, Copy)]
enum Family {
    /// ML-KEM.
    MlKem(MlKemParams),
    /// HQC.
    Hqc(HqcParams),
    /// Classic McEliece.
    McEliece(McElieceParams),
}

impl KemAlgorithm {
    /// Every algorithm, in registry order.
    pub const ALL: &'static [Self] = &[
        Self::MlKem512,
        Self::MlKem768,
        Self::MlKem1024,
        Self::Hqc1,
        Self::Hqc3,
        Self::Hqc5,
        Self::McEliece348864,
        Self::McEliece348864f,
        Self::McEliece460896,
        Self::McEliece460896f,
        Self::McEliece6688128,
        Self::McEliece6688128f,
        Self::McEliece6960119,
        Self::McEliece6960119f,
        Self::McEliece8192128,
        Self::McEliece8192128f,
    ];

    /// The ML-KEM parameter set of `profile`: ML-KEM-768 (`Standard`,
    /// `PostQuantumHybrid`), ML-KEM-1024 (`SovereignPqc`).
    #[must_use]
    pub const fn for_profile(profile: SecurityProfile) -> Self {
        match profile {
            SecurityProfile::Standard | SecurityProfile::PostQuantumHybrid => Self::MlKem768,
            SecurityProfile::SovereignPqc => Self::MlKem1024,
        }
    }

    /// Name (`ML-KEM-768`, `HQC-1`, `mceliece348864`…).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self.family() {
            Family::MlKem(p) => p.name(),
            Family::Hqc(p) => p.name(),
            Family::McEliece(p) => p.name(),
        }
    }

    /// Size of an encapsulation key (bytes).
    #[must_use]
    pub const fn encapsulation_key_len(self) -> usize {
        match self.family() {
            Family::MlKem(p) => p.ek_len(),
            Family::Hqc(p) => p.ek_len(),
            Family::McEliece(p) => p.pk_len(),
        }
    }

    /// Size of a ciphertext (bytes).
    #[must_use]
    pub const fn ciphertext_len(self) -> usize {
        match self.family() {
            Family::MlKem(p) => p.ct_len(),
            Family::Hqc(p) => p.ct_len(),
            Family::McEliece(p) => p.ct_len(),
        }
    }

    /// Size of the raw decapsulation key (bytes): the expanded ML-KEM key
    /// (FIPS 203), the HQC seed, the Classic McEliece private key.
    pub(crate) const fn private_key_len(self) -> usize {
        match self.family() {
            Family::MlKem(p) => p.dk_len(),
            Family::Hqc(p) => p.dk_len(),
            Family::McEliece(p) => p.sk_len(),
        }
    }

    /// Low byte of the envelope code (`envelope.md` §3, `0x05xx`).
    pub(crate) const fn code(self) -> u16 {
        match self {
            Self::MlKem512 => 0x01,
            Self::MlKem768 => 0x02,
            Self::MlKem1024 => 0x03,
            Self::Hqc1 => 0x04,
            Self::Hqc3 => 0x05,
            Self::Hqc5 => 0x06,
            Self::McEliece348864 => 0x07,
            Self::McEliece348864f => 0x08,
            Self::McEliece460896 => 0x09,
            Self::McEliece460896f => 0x0A,
            Self::McEliece6688128 => 0x0B,
            Self::McEliece6688128f => 0x0C,
            Self::McEliece6960119 => 0x0D,
            Self::McEliece6960119f => 0x0E,
            Self::McEliece8192128 => 0x0F,
            Self::McEliece8192128f => 0x10,
        }
    }

    /// Core parameter set.
    const fn family(self) -> Family {
        match self {
            Self::MlKem512 => Family::MlKem(MlKemParams::MlKem512),
            Self::MlKem768 => Family::MlKem(MlKemParams::MlKem768),
            Self::MlKem1024 => Family::MlKem(MlKemParams::MlKem1024),
            Self::Hqc1 => Family::Hqc(HqcParams::Hqc1),
            Self::Hqc3 => Family::Hqc(HqcParams::Hqc3),
            Self::Hqc5 => Family::Hqc(HqcParams::Hqc5),
            Self::McEliece348864 => Family::McEliece(McElieceParams::McEliece348864),
            Self::McEliece348864f => Family::McEliece(McElieceParams::McEliece348864f),
            Self::McEliece460896 => Family::McEliece(McElieceParams::McEliece460896),
            Self::McEliece460896f => Family::McEliece(McElieceParams::McEliece460896f),
            Self::McEliece6688128 => Family::McEliece(McElieceParams::McEliece6688128),
            Self::McEliece6688128f => Family::McEliece(McElieceParams::McEliece6688128f),
            Self::McEliece6960119 => Family::McEliece(McElieceParams::McEliece6960119),
            Self::McEliece6960119f => Family::McEliece(McElieceParams::McEliece6960119f),
            Self::McEliece8192128 => Family::McEliece(McElieceParams::McEliece8192128),
            Self::McEliece8192128f => Family::McEliece(McElieceParams::McEliece8192128f),
        }
    }

    /// Algorithm of an ML-KEM parameter set.
    const fn of_mlkem(p: MlKemParams) -> Self {
        match p {
            MlKemParams::MlKem512 => Self::MlKem512,
            MlKemParams::MlKem768 => Self::MlKem768,
            MlKemParams::MlKem1024 => Self::MlKem1024,
        }
    }
}

/// Translates a `crypto-core` failure on caller input: a malformed key or
/// ciphertext is `InvalidInput`, a policy refusal stays one, the rest is a
/// primitive failure.
fn input_error(e: crypto_core::Error) -> Error {
    let kind = match e {
        crypto_core::Error::InvalidLength
        | crypto_core::Error::InvalidInput
        | crypto_core::Error::Unsupported => ErrorKind::InvalidInput,
        crypto_core::Error::Prohibited { .. } => ErrorKind::Prohibited,
        _ => ErrorKind::Crypto,
    };
    Error::new(kind, e.to_string())
}

/// Core decapsulation key.
enum Decaps {
    /// ML-KEM (boxed: about 2 KiB).
    MlKem(Box<MlKemDecapsKey>),
    /// HQC (boxed: its expanded vectors take about 800 bytes).
    Hqc(Box<HqcDecapsKey>),
    /// Classic McEliece.
    McEliece(McElieceDecapsKey),
}

/// Core encapsulation key.
enum Encaps {
    /// ML-KEM (boxed: about 2 KiB).
    MlKem(Box<MlKemEncapsKey>),
    /// HQC.
    Hqc(HqcEncapsKey),
    /// Classic McEliece.
    McEliece(McElieceEncapsKey),
}

/// A KEM public key: encapsulates a fresh shared secret to the holder of
/// the matching [`DecapsulationKey`].
///
/// Cheap to clone (shared). `Eq` / `Hash` compare the algorithm and the raw
/// encoding.
#[derive(Clone)]
pub struct EncapsulationKey {
    /// Algorithm.
    algorithm: KemAlgorithm,
    /// Core key.
    key: Arc<Encaps>,
}

impl PartialEq for EncapsulationKey {
    fn eq(&self, other: &Self) -> bool {
        self.algorithm == other.algorithm && self.raw() == other.raw()
    }
}

impl Eq for EncapsulationKey {}

impl core::hash::Hash for EncapsulationKey {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.algorithm.hash(state);
        self.raw().hash(state);
    }
}

impl core::fmt::Debug for EncapsulationKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EncapsulationKey")
            .field("algorithm", &self.algorithm)
            .field("len", &self.raw().len())
            .finish()
    }
}

impl EncapsulationKey {
    /// Key from its raw encoding (FIPS 203 `ek` for ML-KEM, the
    /// specification's public key for HQC and Classic McEliece).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] for a wrong size or a malformed key
    /// (for ML-KEM, the FIPS 203 §7.2 modulus check).
    pub fn from_bytes(algorithm: KemAlgorithm, bytes: &[u8]) -> Result<Self> {
        let key = match algorithm.family() {
            Family::MlKem(p) => Encaps::MlKem(Box::new(
                MlKemEncapsKey::from_bytes(p, bytes).map_err(input_error)?,
            )),
            Family::Hqc(p) => Encaps::Hqc(HqcEncapsKey::from_bytes(p, bytes).map_err(input_error)?),
            Family::McEliece(p) => {
                Encaps::McEliece(McElieceEncapsKey::from_bytes(p, bytes).map_err(input_error)?)
            }
        };
        Ok(Self {
            algorithm,
            key: Arc::new(key),
        })
    }

    /// Raw encoding (public).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.raw().to_vec()
    }

    /// The algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> KemAlgorithm {
        self.algorithm
    }

    /// Encapsulates a fresh 32-byte shared secret: returns the ciphertext
    /// to send to the key holder and the secret.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Crypto`] if the random generator is unavailable.
    pub fn encapsulate(&self) -> Result<(Vec<u8>, Secret)> {
        let (ct, ss) = match &*self.key {
            Encaps::MlKem(k) => k.encapsulate(),
            Encaps::Hqc(k) => k.encapsulate(),
            Encaps::McEliece(k) => k.encapsulate(),
        }
        .map_err(input_error)?;
        Ok((ct, Secret(SecretBytes::from_slice(ss.expose_secret()))))
    }

    /// Raw encoding, borrowed.
    fn raw(&self) -> &[u8] {
        match &*self.key {
            Encaps::MlKem(k) => k.as_bytes(),
            Encaps::Hqc(k) => k.as_bytes(),
            Encaps::McEliece(k) => k.as_bytes(),
        }
    }
}

/// A KEM private key and its [`EncapsulationKey`].
///
/// Cheap to clone (shared); wiped when the last clone is dropped, never
/// printed. The only export is [`Self::to_protected`] (encrypted under a
/// password).
///
/// ```
/// use opentls::{DecapsulationKey, KemAlgorithm, SecurityProfile};
///
/// // Receiver: a key for the profile (ML-KEM-768 here).
/// let receiver = DecapsulationKey::generate(SecurityProfile::Standard)?;
/// assert_eq!(receiver.algorithm(), KemAlgorithm::MlKem768);
/// let public = receiver.encapsulation_key().to_bytes();
///
/// // Sender: encapsulates to the published key.
/// let key = opentls::EncapsulationKey::from_bytes(KemAlgorithm::MlKem768, &public)?;
/// let (ciphertext, sent) = key.encapsulate()?;
///
/// // Receiver: same secret.
/// let received = receiver.decapsulate(&ciphertext)?;
/// assert_eq!(received.expose_secret(), sent.expose_secret());
/// # Ok::<(), opentls::Error>(())
/// ```
#[derive(Clone)]
pub struct DecapsulationKey {
    /// Algorithm.
    algorithm: KemAlgorithm,
    /// Core private key (wiped on release).
    key: Arc<Decaps>,
    /// Matching public key (computed once).
    public: EncapsulationKey,
}

impl core::fmt::Debug for DecapsulationKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DecapsulationKey")
            .field("algorithm", &self.algorithm)
            .field("key", &"redacted")
            .finish()
    }
}

impl DecapsulationKey {
    /// New ML-KEM key for `profile` ([`KemAlgorithm::for_profile`]).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Crypto`] if the random generator is unavailable.
    pub fn generate(profile: SecurityProfile) -> Result<Self> {
        Self::generate_with(KemAlgorithm::for_profile(profile))
    }

    /// New key of `algorithm`. Classic McEliece key generation takes from
    /// tens of milliseconds to seconds depending on the set and the CPU.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Crypto`] if the random generator is unavailable.
    pub fn generate_with(algorithm: KemAlgorithm) -> Result<Self> {
        let key = match algorithm.family() {
            Family::MlKem(p) => {
                Decaps::MlKem(Box::new(MlKemDecapsKey::generate(p).map_err(input_error)?))
            }
            Family::Hqc(p) => {
                Decaps::Hqc(Box::new(HqcDecapsKey::generate(p).map_err(input_error)?))
            }
            Family::McEliece(p) => {
                Decaps::McEliece(McElieceDecapsKey::generate(p).map_err(input_error)?)
            }
        };
        Self::assemble(algorithm, key)
    }

    /// Key from its raw encoding: the expanded FIPS 203 decapsulation key
    /// (ML-KEM, hash check of §7.3), the 32-byte seed (HQC), the
    /// specification's private key (Classic McEliece; its public key is
    /// recomputed, which also checks the key).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] for a wrong size or a malformed key.
    pub fn from_bytes(algorithm: KemAlgorithm, bytes: &[u8]) -> Result<Self> {
        let key = match algorithm.family() {
            Family::MlKem(p) => Decaps::MlKem(Box::new(
                MlKemDecapsKey::from_bytes(p, bytes).map_err(input_error)?,
            )),
            Family::Hqc(p) => Decaps::Hqc(Box::new(
                HqcDecapsKey::from_bytes(p, bytes).map_err(input_error)?,
            )),
            Family::McEliece(p) => {
                Decaps::McEliece(McElieceDecapsKey::from_bytes(p, bytes).map_err(input_error)?)
            }
        };
        Self::assemble(algorithm, key)
    }

    /// ML-KEM key from a PEM `PRIVATE KEY` (PKCS#8, RFC 9935 forms), or
    /// `ENCRYPTED PRIVATE KEY` (PBES2) when `password` is given. HQC and
    /// Classic McEliece have no PKCS#8 form.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Decryption`] for a wrong password;
    /// [`ErrorKind::InvalidInput`] for invalid PEM or a key that is not an
    /// ML-KEM key; [`ErrorKind::Prohibited`] for a refused encryption
    /// scheme.
    pub fn from_pem(text: &[u8], password: Option<&[u8]>) -> Result<Self> {
        let key = match password {
            Some(p) => CorePrivateKey::from_pem_with_password(text, p),
            None => CorePrivateKey::from_pem(text),
        }
        .facade()?;
        Self::from_core(key)
    }

    /// ML-KEM key from an unencrypted PKCS#8 `PrivateKeyInfo` (DER).
    ///
    /// # Errors
    ///
    /// As [`Self::from_pem`].
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self> {
        Self::from_core(CorePrivateKey::from_der(der).facade()?)
    }

    /// The algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> KemAlgorithm {
        self.algorithm
    }

    /// The public key.
    #[must_use]
    pub fn encapsulation_key(&self) -> EncapsulationKey {
        self.public.clone()
    }

    /// Recovers the shared secret from `ciphertext`. A well-formed
    /// ciphertext that was not made for this key gives an unrelated secret,
    /// not an error (implicit rejection of the three KEMs): the protocol
    /// built on top must authenticate what the secret protects.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] for a ciphertext of the wrong size (or
    /// with non-zero padding bits, Classic McEliece `6960119`).
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<Secret> {
        let ss = match &*self.key {
            Decaps::MlKem(k) => k.decapsulate(ciphertext),
            Decaps::Hqc(k) => k.decapsulate(ciphertext),
            Decaps::McEliece(k) => k.decapsulate(ciphertext),
        }
        .map_err(input_error)?;
        Ok(Secret(SecretBytes::from_slice(ss.expose_secret())))
    }

    /// The key protected by `password`: an envelope of kind
    /// [`EnvelopeKind::ProtectedKemKey`] (Argon2id, 64 MiB, 3 passes, 4
    /// lanes, random salt; AES-256-GCM-SIV; `envelope.md` §5). This is the
    /// only export of the key.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] for an empty password;
    /// [`ErrorKind::Crypto`] if the random generator is unavailable.
    pub fn to_protected(&self, password: &[u8]) -> Result<Vec<u8>> {
        self.protect_with(password, Argon2Cost::STANDARD, random()?, random()?)
    }

    /// Key from [`Self::to_protected`]'s output and its password.
    ///
    /// The Argon2id cost is read from the envelope (up to the `envelope.md`
    /// §2 maximum): only use envelopes you stored yourself.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Decryption`] for a wrong password or a changed
    /// envelope; [`ErrorKind::InvalidInput`] for an invalid envelope or one
    /// of another kind.
    pub fn from_protected(bytes: &[u8], password: &[u8]) -> Result<Self> {
        let env = Envelope::from_bytes(bytes)?;
        let Algorithm::KemKey(algorithm) = env.algorithm() else {
            return Err(Error::invalid("not a protected KEM key envelope"));
        };
        let (Some(params), Some(salt), Some(nonce), Some(wrapped)) =
            (env.field(0), env.field(1), env.field(2), env.field(3))
        else {
            return Err(Error::invalid("not a protected KEM key envelope"));
        };
        let wrapping = argon2id(password, salt, Argon2Cost::decode(params)?)?;
        let aad = prefix_of(
            EnvelopeKind::ProtectedKemKey,
            env.algorithm(),
            &[params, salt, nonce],
        );
        let raw = open_aead(wrapping.expose_secret(), nonce, &aad, wrapped)?;
        // Authenticated: a key that does not parse was never written by
        // `to_protected`.
        Self::from_bytes(algorithm, raw.expose_secret()).map_err(|_| decryption_failed())
    }

    /// [`Self::to_protected`] with given cost, salt and nonce.
    fn protect_with(
        &self,
        password: &[u8],
        cost: Argon2Cost,
        salt: [u8; SALT_LEN],
        nonce: [u8; NONCE_LEN],
    ) -> Result<Vec<u8>> {
        check_export_password(password)?;
        let params = cost.check()?.encode();
        let wrapping = argon2id(password, &salt, cost)?;
        let algorithm = Algorithm::KemKey(self.algorithm);
        let aad = prefix_of(
            EnvelopeKind::ProtectedKemKey,
            algorithm,
            &[&params, &salt, &nonce],
        );
        let raw = self.raw_secret();
        let wrapped = seal_aead(wrapping.expose_secret(), &nonce, &aad, raw.expose_secret())?;
        let env = Envelope::new(
            EnvelopeKind::ProtectedKemKey,
            algorithm,
            vec![params.to_vec(), salt.to_vec(), nonce.to_vec(), wrapped],
        )?;
        Ok(env.to_bytes())
    }

    /// Raw private key (protected memory).
    fn raw_secret(&self) -> SecretBytes {
        match &*self.key {
            Decaps::MlKem(k) => k.to_bytes(),
            Decaps::Hqc(k) => k.to_bytes(),
            Decaps::McEliece(k) => k.to_bytes(),
        }
    }

    /// Wraps an ML-KEM key read by `formats-store`.
    fn from_core(key: CorePrivateKey) -> Result<Self> {
        match key {
            CorePrivateKey::MlKem(k) => {
                let algorithm = KemAlgorithm::of_mlkem(k.params());
                Self::assemble(algorithm, Decaps::MlKem(k))
            }
            _ => Err(Error::invalid("not an ML-KEM private key")),
        }
    }

    /// Key and its public key.
    fn assemble(algorithm: KemAlgorithm, key: Decaps) -> Result<Self> {
        let public = match &key {
            Decaps::MlKem(k) => Encaps::MlKem(Box::new(k.encaps_key())),
            Decaps::Hqc(k) => Encaps::Hqc(k.encaps_key()),
            Decaps::McEliece(k) => Encaps::McEliece(k.encaps_key().map_err(input_error)?),
        };
        Ok(Self {
            algorithm,
            key: Arc::new(key),
            public: EncapsulationKey {
                algorithm,
                key: Arc::new(public),
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Cheapest accepted Argon2id cost (tests only).
    const FAST: Argon2Cost = Argon2Cost {
        memory_kib: 19_456,
        passes: 2,
        lanes: 1,
    };

    /// Round trip, raw import / export and refusals for one algorithm.
    fn round_trip(algorithm: KemAlgorithm) {
        let dk = DecapsulationKey::generate_with(algorithm).unwrap();
        assert_eq!(dk.algorithm(), algorithm);
        let ek = dk.encapsulation_key();
        assert_eq!(ek.to_bytes().len(), algorithm.encapsulation_key_len());
        let (ct, ss) = ek.encapsulate().unwrap();
        assert_eq!(ct.len(), algorithm.ciphertext_len());
        assert_eq!(ss.len(), 32);
        assert_eq!(
            dk.decapsulate(&ct).unwrap().expose_secret(),
            ss.expose_secret()
        );
        // Public key import.
        let back = EncapsulationKey::from_bytes(algorithm, &ek.to_bytes()).unwrap();
        assert_eq!(back, ek);
        let (ct2, ss2) = back.encapsulate().unwrap();
        assert_eq!(
            dk.decapsulate(&ct2).unwrap().expose_secret(),
            ss2.expose_secret()
        );
        // Private key import (raw), same public key.
        let raw = dk.raw_secret();
        let dk2 = DecapsulationKey::from_bytes(algorithm, raw.expose_secret()).unwrap();
        assert_eq!(dk2.encapsulation_key(), ek);
        // Wrong sizes.
        assert_eq!(
            dk.decapsulate(&ct[1..]).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            EncapsulationKey::from_bytes(algorithm, &ek.to_bytes()[1..])
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            DecapsulationKey::from_bytes(algorithm, &raw.expose_secret()[1..])
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
        // A changed ciphertext gives another secret (implicit rejection).
        let mut bad = ct.clone();
        bad[0] ^= 1;
        if let Ok(other) = dk.decapsulate(&bad) {
            assert_ne!(other.expose_secret(), ss.expose_secret());
        }
        let dbg = format!("{dk:?}");
        assert!(dbg.contains("redacted"), "{dbg}");
    }

    #[test]
    fn ml_kem_and_hqc_round_trips() {
        for a in [
            KemAlgorithm::MlKem512,
            KemAlgorithm::MlKem768,
            KemAlgorithm::MlKem1024,
            KemAlgorithm::Hqc1,
            KemAlgorithm::Hqc3,
            KemAlgorithm::Hqc5,
        ] {
            round_trip(a);
        }
    }

    /// The ten Classic McEliece sets (about 6 s: key generation and the
    /// public key recomputed from the raw private key).
    #[test]
    fn mceliece_all_sets() {
        for &a in &KemAlgorithm::ALL[6..] {
            round_trip(a);
        }
    }

    #[test]
    fn profiles_choose_ml_kem() {
        for (p, a) in [
            (SecurityProfile::Standard, KemAlgorithm::MlKem768),
            (SecurityProfile::PostQuantumHybrid, KemAlgorithm::MlKem768),
            (SecurityProfile::SovereignPqc, KemAlgorithm::MlKem1024),
        ] {
            assert_eq!(DecapsulationKey::generate(p).unwrap().algorithm(), a);
        }
    }

    #[test]
    fn names_and_codes() {
        let mut codes: Vec<u16> = KemAlgorithm::ALL.iter().map(|a| a.code()).collect();
        codes.dedup();
        assert_eq!(codes.len(), 16);
        assert_eq!(KemAlgorithm::Hqc1.name(), "HQC-1");
        assert_eq!(KemAlgorithm::MlKem768.name(), "ML-KEM-768");
        assert_eq!(KemAlgorithm::McEliece8192128f.name(), "mceliece8192128f");
        // Classic McEliece 8192128: 1,357,824-byte public key.
        assert_eq!(
            KemAlgorithm::McEliece8192128.encapsulation_key_len(),
            1_357_824
        );
    }

    #[test]
    fn protected_round_trip_and_refusals() {
        for a in [KemAlgorithm::MlKem768, KemAlgorithm::Hqc1] {
            let dk = DecapsulationKey::generate_with(a).unwrap();
            let bytes = dk
                .protect_with(b"pw", FAST, [7; SALT_LEN], [9; NONCE_LEN])
                .unwrap();
            assert_eq!(&bytes[..6], b"OTLS\x01\x05");
            assert_eq!(
                Envelope::from_bytes(&bytes).unwrap().kind(),
                EnvelopeKind::ProtectedKemKey
            );
            let back = DecapsulationKey::from_protected(&bytes, b"pw").unwrap();
            assert_eq!(back.algorithm(), a);
            assert_eq!(back.encapsulation_key(), dk.encapsulation_key());
            assert_eq!(
                DecapsulationKey::from_protected(&bytes, b"px")
                    .unwrap_err()
                    .kind(),
                ErrorKind::Decryption
            );
            // Any changed byte after the header: refused.
            let mut t = bytes.clone();
            let last = t.len() - 1;
            t[last] ^= 1;
            assert_eq!(
                DecapsulationKey::from_protected(&t, b"pw")
                    .unwrap_err()
                    .kind(),
                ErrorKind::Decryption
            );
            assert_eq!(
                dk.protect_with(b"", FAST, [7; SALT_LEN], [9; NONCE_LEN])
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidInput
            );
        }
        // Another kind of envelope.
        let sealing = crate::SealingKey::generate().unwrap();
        let sealed = sealing.seal(b"x", b"").unwrap().to_bytes();
        assert_eq!(
            DecapsulationKey::from_protected(&sealed, b"pw")
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
    }

    /// Relabelling a protected ML-KEM-768 key as ML-KEM-512 breaks the
    /// size check or the authentication: never a key of another set.
    #[test]
    fn protected_relabel_is_refused() {
        let dk = DecapsulationKey::generate_with(KemAlgorithm::Hqc1).unwrap();
        let mut bytes = dk
            .protect_with(b"pw", FAST, [1; SALT_LEN], [2; NONCE_LEN])
            .unwrap();
        // HQC-1 and HQC-3 keys have the same size (32-byte seed).
        bytes[7] = 0x05;
        assert_eq!(
            DecapsulationKey::from_protected(&bytes, b"pw")
                .unwrap_err()
                .kind(),
            ErrorKind::Decryption
        );
    }

    #[test]
    fn pkcs8_import_of_ml_kem_only() {
        let core =
            CorePrivateKey::generate(formats_store::key::KeySpec::MlKem(MlKemParams::MlKem1024))
                .unwrap();
        let der = core.to_der().unwrap();
        let k = DecapsulationKey::from_pkcs8_der(der.expose_secret()).unwrap();
        assert_eq!(k.algorithm(), KemAlgorithm::MlKem1024);
        let pem = core.to_pem().unwrap();
        let k2 = DecapsulationKey::from_pem(pem.expose_secret(), None).unwrap();
        assert_eq!(k2.encapsulation_key(), k.encapsulation_key());
        let ed = CorePrivateKey::generate(formats_store::key::KeySpec::Ed25519).unwrap();
        assert_eq!(
            DecapsulationKey::from_pkcs8_der(ed.to_der().unwrap().expose_secret())
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
    }
}
