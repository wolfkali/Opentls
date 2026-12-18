//! Secret vault (decisions.md §1.23): secrets stay inside; callers hold
//! only handles (`SecretId`) and ask the vault to sign, seal, MAC or derive.
//!
//! Meant for API boundaries (CLI, PASETO, `compat-openssl`); internal code
//! keeps using [`SecretBytes`] directly (no indirection on hot paths).
//!
//! Guarantees:
//!
//! - **owned vault**: no global state, no shared lock (CLAUDE.md §0.1);
//!   a handle from another vault is rejected (random vault id);
//! - **typed handles** (`SecretId<Symmetric>`, `SecretId<Signing>`,
//!   `SecretId<Password>`): a signing key cannot be used as a symmetric key;
//! - **no reuse**: a freed slot bumps its generation, so the old handle is
//!   rejected ([`Error::InvalidInput`]);
//! - **protected storage**: `SecretBytes` (locked memory, excluded from core
//!   dumps, wiped on free) and `crypto-core` private keys (wiped on free);
//! - **explicit export**: refused unless the secret was stored as exportable;
//! - **bounded size**: at most [`MAX_ENTRIES`] secrets (anti-DoS).
//!
//! Tests: module tests (revocation, generation, foreign vault, kinds,
//! operations).

use crate::Error;
use crate::aead::{AesGcm, ChaCha20Poly1305};
use crate::cipher::Aes;
use crate::curve448::{Ed448PrivateKey, Ed448Variant};
use crate::curve25519::{Ed25519PrivateKey, Ed25519Variant};
use crate::digest::DigestAlgorithm;
use crate::ec::{EcCurve, EcPrivateKey, EcdsaNonce};
use crate::pqc::{MlDsaParams, MlDsaPrivateKey, SlhDsaParams, SlhDsaPrivateKey};
use crate::secret::SecretBytes;
use core::fmt;
use core::marker::PhantomData;

/// Maximum number of secrets per vault.
pub const MAX_ENTRIES: usize = 1 << 16;

/// Secret kind (type parameter of [`SecretId`]).
pub trait Kind: sealed::Sealed {}

/// Symmetric key (AEAD, HMAC, HKDF).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Symmetric {}
/// Signing private key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signing {}
/// Password (comparison; derivation done by the caller).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Password {}

impl Kind for Symmetric {}
impl Kind for Signing {}
impl Kind for Password {}

/// Seals [`Kind`]: no other kind outside this module.
mod sealed {
    /// Actual kind of an entry (runtime check on top of the type).
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub enum Tag {
        /// Symmetric key.
        Symmetric,
        /// Signing key.
        Signing,
        /// Password.
        Password,
    }

    /// Sealed supertrait of [`super::Kind`].
    pub trait Sealed {
        /// Kind tag.
        const TAG: Tag;
    }
    impl Sealed for super::Symmetric {
        const TAG: Tag = Tag::Symmetric;
    }
    impl Sealed for super::Signing {
        const TAG: Tag = Tag::Signing;
    }
    impl Sealed for super::Password {
        const TAG: Tag = Tag::Password;
    }
}
use sealed::Tag;

/// Handle to a secret stored in a vault (copyable, holds no secret).
pub struct SecretId<K: Kind> {
    /// Owning vault.
    vault: u64,
    /// Slot.
    index: u32,
    /// Slot generation.
    generation: u32,
    /// Kind.
    kind: PhantomData<K>,
}

impl<K: Kind> Clone for SecretId<K> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<K: Kind> Copy for SecretId<K> {}
impl<K: Kind> PartialEq for SecretId<K> {
    fn eq(&self, o: &Self) -> bool {
        self.vault == o.vault && self.index == o.index && self.generation == o.generation
    }
}
impl<K: Kind> Eq for SecretId<K> {}
impl<K: Kind> fmt::Debug for SecretId<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretId({}#{})", self.index, self.generation)
    }
}

/// Whether export is allowed (set when the secret is stored).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Export {
    /// Never exportable (recommended default).
    Never,
    /// Exportable through [`SecretVault::export`].
    Allowed,
}

/// Signature algorithm of a vault key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningAlgorithm {
    /// Pure Ed25519.
    Ed25519,
    /// Pure Ed448 (no context).
    Ed448,
    /// ECDSA P-256 / SHA-256, signature `r ‖ s` (64 bytes).
    EcdsaP256Sha256,
    /// ECDSA P-384 / SHA-384, signature `r ‖ s` (96 bytes).
    EcdsaP384Sha384,
    /// ML-DSA (FIPS 204), empty context, hedged signature.
    MlDsa(MlDsaParams),
    /// SLH-DSA (FIPS 205), empty context, randomized signature.
    SlhDsa(SlhDsaParams),
}

/// AEAD usable with a vault symmetric key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AeadAlgorithm {
    /// AES-128-GCM (16-byte key) or AES-256-GCM (32 bytes).
    AesGcm,
    /// ChaCha20-Poly1305 (32-byte key).
    ChaCha20Poly1305,
}

/// Checks the key length documented for `alg` (AES-GCM: 16 or 32 bytes, no
/// AES-192; ChaCha20-Poly1305: 32 bytes).
fn aead_key_len(alg: AeadAlgorithm, key: &[u8]) -> Result<(), Error> {
    let ok = match alg {
        AeadAlgorithm::AesGcm => matches!(key.len(), 16 | 32),
        AeadAlgorithm::ChaCha20Poly1305 => key.len() == 32,
    };
    if ok {
        Ok(())
    } else {
        Err(Error::InvalidLength)
    }
}

/// Stored signing private key.
enum SigningKey {
    /// Ed25519.
    Ed25519(Box<Ed25519PrivateKey>),
    /// Ed448.
    Ed448(Box<Ed448PrivateKey>),
    /// ECDSA.
    Ec(Box<EcPrivateKey>),
    /// ML-DSA.
    MlDsa(Box<MlDsaPrivateKey>),
    /// SLH-DSA.
    SlhDsa(Box<SlhDsaPrivateKey>),
}

/// Slot content.
enum Entry {
    /// Bytes (symmetric key, password).
    Bytes(SecretBytes),
    /// Signing key.
    Signing(SigningKey),
}

/// Vault slot.
struct Slot {
    /// Generation (bumped on every free).
    generation: u32,
    /// Content, kind and export policy.
    entry: Option<(Entry, Export, Tag)>,
}

/// Secret vault.
pub struct SecretVault {
    /// Random vault id.
    id: u64,
    /// Slots.
    slots: Vec<Slot>,
    /// Free slots.
    free: Vec<u32>,
}

impl fmt::Debug for SecretVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretVault")
            .field("entries", &self.len())
            .finish_non_exhaustive()
    }
}

impl SecretVault {
    /// Empty vault.
    ///
    /// # Errors
    ///
    /// Random generator unavailable.
    pub fn new() -> Result<Self, Error> {
        let mut id = [0u8; 8];
        crate::rand::bytes(&mut id)?;
        Ok(Self {
            id: u64::from_le_bytes(id),
            slots: Vec::new(),
            free: Vec::new(),
        })
    }

    /// Number of stored secrets.
    #[must_use]
    pub fn len(&self) -> usize {
        self.slots.len() - self.free.len()
    }

    /// Whether the vault is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Stores an entry.
    fn put<K: Kind>(&mut self, entry: Entry, export: Export) -> Result<SecretId<K>, Error> {
        let index = if let Some(i) = self.free.pop() {
            i
        } else {
            if self.slots.len() >= MAX_ENTRIES {
                return Err(Error::InvalidInput);
            }
            let i = u32::try_from(self.slots.len()).map_err(|_| Error::InvalidInput)?;
            self.slots.push(Slot {
                generation: 0,
                entry: None,
            });
            i
        };
        let slot = self
            .slots
            .get_mut(usize::try_from(index).map_err(|_| Error::InvalidInput)?)
            .ok_or(Error::InvalidInput)?;
        slot.entry = Some((entry, export, K::TAG));
        Ok(SecretId {
            vault: self.id,
            index,
            generation: slot.generation,
            kind: PhantomData,
        })
    }

    /// Entry of a valid handle (right vault, generation and kind).
    fn get<K: Kind>(&self, id: SecretId<K>) -> Result<(&Entry, Export), Error> {
        if id.vault != self.id {
            return Err(Error::InvalidInput);
        }
        let slot = self
            .slots
            .get(usize::try_from(id.index).map_err(|_| Error::InvalidInput)?)
            .ok_or(Error::InvalidInput)?;
        match &slot.entry {
            Some((e, x, tag)) if slot.generation == id.generation && *tag == K::TAG => Ok((e, *x)),
            _ => Err(Error::InvalidInput),
        }
    }

    /// Bytes of a valid handle.
    fn bytes<K: Kind>(&self, id: SecretId<K>) -> Result<&SecretBytes, Error> {
        match self.get(id)? {
            (Entry::Bytes(b), _) => Ok(b),
            (Entry::Signing(_), _) => Err(Error::InvalidInput),
        }
    }

    /// Stores a symmetric key (copied into protected memory).
    ///
    /// # Errors
    ///
    /// Empty key or longer than 1024 bytes; vault full.
    pub fn insert_symmetric(
        &mut self,
        key: &[u8],
        export: Export,
    ) -> Result<SecretId<Symmetric>, Error> {
        if key.is_empty() || key.len() > 1024 {
            return Err(Error::InvalidLength);
        }
        self.put(Entry::Bytes(SecretBytes::from_slice(key)), export)
    }

    /// Generates a random `len`-byte symmetric key.
    ///
    /// # Errors
    ///
    /// Length 0 or above 1024; randomness unavailable; vault full.
    pub fn generate_symmetric(
        &mut self,
        len: usize,
        export: Export,
    ) -> Result<SecretId<Symmetric>, Error> {
        if len == 0 || len > 1024 {
            return Err(Error::InvalidLength);
        }
        let mut k = SecretBytes::zeroed(len);
        crate::rand::bytes(k.expose_secret_mut())?;
        self.put(Entry::Bytes(k), export)
    }

    /// Stores a password (never exportable).
    ///
    /// # Errors
    ///
    /// Password longer than 4096 bytes; vault full.
    pub fn insert_password(&mut self, password: &[u8]) -> Result<SecretId<Password>, Error> {
        if password.len() > 4096 {
            return Err(Error::InvalidLength);
        }
        self.put(
            Entry::Bytes(SecretBytes::from_slice(password)),
            Export::Never,
        )
    }

    /// Generates a signing key.
    ///
    /// # Errors
    ///
    /// Randomness unavailable; vault full.
    pub fn generate_signing(&mut self, alg: SigningAlgorithm) -> Result<SecretId<Signing>, Error> {
        let key = match alg {
            SigningAlgorithm::Ed25519 => {
                SigningKey::Ed25519(Box::new(Ed25519PrivateKey::generate()?))
            }
            SigningAlgorithm::Ed448 => SigningKey::Ed448(Box::new(Ed448PrivateKey::generate()?)),
            SigningAlgorithm::EcdsaP256Sha256 => {
                SigningKey::Ec(Box::new(EcPrivateKey::generate(EcCurve::P256)?))
            }
            SigningAlgorithm::EcdsaP384Sha384 => {
                SigningKey::Ec(Box::new(EcPrivateKey::generate(EcCurve::P384)?))
            }
            SigningAlgorithm::MlDsa(p) => {
                SigningKey::MlDsa(Box::new(MlDsaPrivateKey::generate(p)?))
            }
            SigningAlgorithm::SlhDsa(p) => {
                SigningKey::SlhDsa(Box::new(SlhDsaPrivateKey::generate(p)?))
            }
        };
        self.put(Entry::Signing(key), Export::Never)
    }

    /// Stores a signing key given in serialized form (Ed25519 / Ed448 seed,
    /// ECDSA scalar, `crypto-core` ML-DSA or SLH-DSA private key).
    ///
    /// # Errors
    ///
    /// Key invalid for the algorithm; vault full.
    pub fn insert_signing(
        &mut self,
        alg: SigningAlgorithm,
        private: &[u8],
        export: Export,
    ) -> Result<SecretId<Signing>, Error> {
        let key = match alg {
            SigningAlgorithm::Ed25519 => {
                let s: &[u8; 32] = private.try_into().map_err(|_| Error::InvalidLength)?;
                SigningKey::Ed25519(Box::new(Ed25519PrivateKey::from_seed(s)))
            }
            SigningAlgorithm::Ed448 => {
                let s: &[u8; 57] = private.try_into().map_err(|_| Error::InvalidLength)?;
                SigningKey::Ed448(Box::new(Ed448PrivateKey::from_seed(s)))
            }
            SigningAlgorithm::EcdsaP256Sha256 => {
                SigningKey::Ec(Box::new(EcPrivateKey::from_bytes(EcCurve::P256, private)?))
            }
            SigningAlgorithm::EcdsaP384Sha384 => {
                SigningKey::Ec(Box::new(EcPrivateKey::from_bytes(EcCurve::P384, private)?))
            }
            SigningAlgorithm::MlDsa(p) => {
                SigningKey::MlDsa(Box::new(MlDsaPrivateKey::from_bytes(p, private)?))
            }
            SigningAlgorithm::SlhDsa(p) => {
                SigningKey::SlhDsa(Box::new(SlhDsaPrivateKey::from_bytes(p, private)?))
            }
        };
        self.put(Entry::Signing(key), export)
    }

    /// Removes (wipes) a secret; its handle becomes invalid.
    ///
    /// # Errors
    ///
    /// Invalid handle (other vault, already removed, other kind).
    pub fn remove<K: Kind>(&mut self, id: SecretId<K>) -> Result<(), Error> {
        self.get(id)?;
        let slot = self
            .slots
            .get_mut(usize::try_from(id.index).map_err(|_| Error::InvalidInput)?)
            .ok_or(Error::InvalidInput)?;
        // Wiped by the secret types' `Drop`.
        slot.entry = None;
        slot.generation = slot.generation.wrapping_add(1);
        // Exhausted slot (generation wrapped to 0): never reused.
        if slot.generation != 0 {
            self.free.push(id.index);
        }
        Ok(())
    }

    /// Signs `msg`.
    ///
    /// # Errors
    ///
    /// Invalid handle; primitive failure.
    pub fn sign(&self, id: SecretId<Signing>, msg: &[u8]) -> Result<Vec<u8>, Error> {
        let (Entry::Signing(k), _) = self.get(id)? else {
            return Err(Error::InvalidInput);
        };
        match k {
            SigningKey::Ed25519(k) => Ok(k.sign(msg, Ed25519Variant::Pure)?.to_vec()),
            SigningKey::Ed448(k) => Ok(k.sign(msg, Ed448Variant::Pure(&[]))?.to_vec()),
            SigningKey::Ec(k) => {
                let curve = k.public_key().curve();
                let alg = if curve == EcCurve::P384 {
                    DigestAlgorithm::Sha384
                } else {
                    DigestAlgorithm::Sha256
                };
                let mut d = [0u8; 64];
                let n = crate::digest::hash(alg, msg, &mut d)?;
                let (r, s) = k.sign(d.get(..n).ok_or(Error::InvalidLength)?, EcdsaNonce::Random)?;
                let w = curve.scalar_len();
                let mut out = vec![0u8; 2 * w];
                fixed(&r, out.get_mut(..w).ok_or(Error::InvalidLength)?)?;
                fixed(&s, out.get_mut(w..).ok_or(Error::InvalidLength)?)?;
                Ok(out)
            }
            SigningKey::MlDsa(k) => k.sign(msg, &[], false),
            SigningKey::SlhDsa(k) => k.sign(msg, &[], false),
        }
    }

    /// Public key of a signing key, in `crypto-core` raw encoding (32 / 57
    /// bytes for EdDSA, uncompressed SEC 1 point, ML-DSA / SLH-DSA key).
    ///
    /// # Errors
    ///
    /// Invalid handle.
    pub fn public_key(&self, id: SecretId<Signing>) -> Result<Vec<u8>, Error> {
        let (Entry::Signing(k), _) = self.get(id)? else {
            return Err(Error::InvalidInput);
        };
        Ok(match k {
            SigningKey::Ed25519(k) => k.public_key().to_bytes().to_vec(),
            SigningKey::Ed448(k) => k.public_key().to_bytes().to_vec(),
            SigningKey::Ec(k) => k.public_key().to_sec1(false),
            SigningKey::MlDsa(k) => k.public_key().as_bytes().to_vec(),
            SigningKey::SlhDsa(k) => k.public_key().as_bytes().to_vec(),
        })
    }

    /// HMAC of `data` under key `id`.
    ///
    /// # Errors
    ///
    /// Invalid handle; algorithm refused.
    pub fn hmac(
        &self,
        id: SecretId<Symmetric>,
        alg: DigestAlgorithm,
        data: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let mut m = crate::mac::HmacAny::new(alg, self.bytes(id)?.expose_secret())?;
        m.update(data);
        let mut out = vec![0u8; m.output_len()];
        let n = m.finalize_into(&mut out)?;
        out.truncate(n);
        Ok(out)
    }

    /// Checks HMAC `tag` in constant time.
    ///
    /// # Errors
    ///
    /// [`Error::VerificationFailed`] on mismatch; invalid handle.
    pub fn hmac_verify(
        &self,
        id: SecretId<Symmetric>,
        alg: DigestAlgorithm,
        data: &[u8],
        tag: &[u8],
    ) -> Result<(), Error> {
        let mut m = crate::mac::HmacAny::new(alg, self.bytes(id)?.expose_secret())?;
        m.update(data);
        m.verify(tag)
    }

    /// Derives with HKDF a new `len`-byte symmetric key, stored in the vault
    /// (never exportable).
    ///
    /// # Errors
    ///
    /// Invalid handle; length refused; vault full.
    pub fn hkdf(
        &mut self,
        id: SecretId<Symmetric>,
        alg: DigestAlgorithm,
        salt: &[u8],
        info: &[u8],
        len: usize,
    ) -> Result<SecretId<Symmetric>, Error> {
        if len == 0 || len > 1024 {
            return Err(Error::InvalidLength);
        }
        let mut okm = SecretBytes::zeroed(len);
        crate::kdf::hkdf(
            alg,
            salt,
            self.bytes(id)?.expose_secret(),
            info,
            okm.expose_secret_mut(),
        )?;
        self.put(Entry::Bytes(okm), Export::Never)
    }

    /// Seals `plaintext` (AEAD) under a caller-supplied `nonce`; returns
    /// `ciphertext ‖ tag`.
    ///
    /// **Nonce uniqueness is the caller's duty**: sealing two messages under
    /// the same key and nonce reveals their XOR and, for both algorithms,
    /// allows tag forgery. The vault cannot check it (it keeps no nonce
    /// history); use [`SecretVault::seal_random`] unless the nonce comes from
    /// a counter that never repeats for this key.
    ///
    /// # Errors
    ///
    /// Invalid handle; key length other than the one documented for `alg`
    /// (AES-GCM: 16 or 32 bytes; ChaCha20-Poly1305: 32 bytes); wrong nonce
    /// length. On failure no ciphertext is returned and the internal copy of
    /// the plaintext is wiped.
    pub fn seal(
        &self,
        id: SecretId<Symmetric>,
        alg: AeadAlgorithm,
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let key = self.bytes(id)?.expose_secret();
        aead_key_len(alg, key)?;
        let mut buf = plaintext.to_vec();
        let sealed = match alg {
            AeadAlgorithm::AesGcm => {
                Aes::new(key).and_then(|a| AesGcm::new(a).seal_in_place(nonce, aad, &mut buf))
            }
            AeadAlgorithm::ChaCha20Poly1305 => <&[u8; 32]>::try_from(key)
                .ok()
                .zip(<&[u8; 12]>::try_from(nonce).ok())
                .ok_or(Error::InvalidLength)
                .and_then(|(k, n)| ChaCha20Poly1305::new(k).seal_in_place(n, aad, &mut buf)),
        };
        match sealed {
            Ok(tag) => {
                buf.extend_from_slice(&tag);
                Ok(buf)
            }
            Err(e) => {
                // The buffer may hold the plaintext (or part of it).
                crate::sys::zeroize(&mut buf);
                Err(e)
            }
        }
    }

    /// Seals `plaintext` (AEAD) under a fresh random 12-byte nonce drawn from
    /// the DRBG; returns `(nonce, ciphertext ‖ tag)`. The nonce is public and
    /// must be stored with the ciphertext for [`SecretVault::open`].
    ///
    /// Random 96-bit nonces stay safe up to about 2³² messages per key
    /// (SP 800-38D §8.3); rotate the key (e.g. [`SecretVault::hkdf`]) well
    /// before that.
    ///
    /// # Errors
    ///
    /// As [`SecretVault::seal`]; random generator failure.
    pub fn seal_random(
        &self,
        id: SecretId<Symmetric>,
        alg: AeadAlgorithm,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<([u8; 12], Vec<u8>), Error> {
        let mut nonce = [0u8; 12];
        crate::rand::bytes(&mut nonce)?;
        let sealed = self.seal(id, alg, &nonce, aad, plaintext)?;
        Ok((nonce, sealed))
    }

    /// Opens `ciphertext ‖ tag`; returns the plaintext in protected memory.
    ///
    /// # Errors
    ///
    /// [`Error::VerificationFailed`] on a bad tag; invalid handle; wrong
    /// lengths.
    pub fn open(
        &self,
        id: SecretId<Symmetric>,
        alg: AeadAlgorithm,
        nonce: &[u8],
        aad: &[u8],
        sealed: &[u8],
    ) -> Result<SecretBytes, Error> {
        let key = self.bytes(id)?.expose_secret();
        aead_key_len(alg, key)?;
        let split = sealed.len().checked_sub(16).ok_or(Error::InvalidLength)?;
        let (ct, tag) = sealed.split_at(split);
        let mut buf = SecretBytes::from_slice(ct);
        match alg {
            AeadAlgorithm::AesGcm => {
                AesGcm::new(Aes::new(key)?).open_in_place(
                    nonce,
                    aad,
                    buf.expose_secret_mut(),
                    tag,
                )?;
            }
            AeadAlgorithm::ChaCha20Poly1305 => {
                let k: &[u8; 32] = key.try_into().map_err(|_| Error::InvalidLength)?;
                let n: &[u8; 12] = nonce.try_into().map_err(|_| Error::InvalidLength)?;
                let t: &[u8; 16] = tag.try_into().map_err(|_| Error::InvalidLength)?;
                ChaCha20Poly1305::new(k).open_in_place(n, aad, buf.expose_secret_mut(), t)?;
            }
        }
        Ok(buf)
    }

    /// Compares a secret (password, key) with `candidate` in constant time.
    ///
    /// # Errors
    ///
    /// Invalid handle.
    pub fn ct_eq<K: Kind>(&self, id: SecretId<K>, candidate: &[u8]) -> Result<bool, Error> {
        Ok(self.bytes(id)?.ct_eq(candidate))
    }

    /// Scoped access to the bytes of a symmetric key or password, for project
    /// constructions outside the vault (PASETO, PBKDF2 / Argon2 of a
    /// password); the reference cannot escape `f`.
    ///
    /// # Errors
    ///
    /// Invalid handle.
    pub fn with_secret<K: Kind, R>(
        &self,
        id: SecretId<K>,
        f: impl FnOnce(&[u8]) -> R,
    ) -> Result<R, Error> {
        Ok(f(self.bytes(id)?.expose_secret()))
    }

    /// Exports a copy of a secret stored as exportable (symmetric bytes, or
    /// the serialized form of a signing key).
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`]: secret not exportable; invalid handle.
    pub fn export<K: Kind>(&self, id: SecretId<K>) -> Result<SecretBytes, Error> {
        let (e, x) = self.get(id)?;
        if x != Export::Allowed {
            return Err(Error::Unsupported);
        }
        Ok(match e {
            Entry::Bytes(b) => b.duplicate(),
            Entry::Signing(SigningKey::Ed25519(k)) => {
                SecretBytes::from_slice(k.seed().expose_secret())
            }
            Entry::Signing(SigningKey::Ed448(k)) => {
                SecretBytes::from_slice(k.seed().expose_secret())
            }
            Entry::Signing(SigningKey::Ec(k)) => k.d(),
            Entry::Signing(SigningKey::MlDsa(k)) => k.to_bytes(),
            Entry::Signing(SigningKey::SlhDsa(k)) => k.to_bytes(),
        })
    }
}

/// Writes big-endian integer `v` on exactly `out.len()` bytes.
fn fixed(v: &[u8], out: &mut [u8]) -> Result<(), Error> {
    let v = v
        .get(v.iter().take_while(|&&b| b == 0).count()..)
        .unwrap_or_default();
    let pad = out.len().checked_sub(v.len()).ok_or(Error::InvalidLength)?;
    out.get_mut(pad..)
        .ok_or(Error::InvalidLength)?
        .copy_from_slice(v);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_are_checked() {
        let mut v = SecretVault::new().unwrap();
        let mut w = SecretVault::new().unwrap();
        let k = v.insert_symmetric(&[7u8; 32], Export::Never).unwrap();
        // Other vault: rejected.
        assert_eq!(
            w.hmac(k, DigestAlgorithm::Sha256, b"x"),
            Err(Error::InvalidInput)
        );
        let mac = v.hmac(k, DigestAlgorithm::Sha256, b"x").unwrap();
        assert!(
            v.hmac_verify(k, DigestAlgorithm::Sha256, b"x", &mac)
                .is_ok()
        );
        assert!(
            v.hmac_verify(k, DigestAlgorithm::Sha256, b"y", &mac)
                .is_err()
        );
        // Not exportable.
        assert_eq!(v.export(k).map(|_| ()), Err(Error::Unsupported));
        // Removed: the handle stays dead even when the slot is reused.
        v.remove(k).unwrap();
        assert!(v.is_empty());
        let k2 = v.insert_symmetric(&[8u8; 32], Export::Allowed).unwrap();
        assert_ne!(k, k2);
        assert_eq!(
            v.hmac(k, DigestAlgorithm::Sha256, b"x"),
            Err(Error::InvalidInput)
        );
        assert_eq!(v.remove(k), Err(Error::InvalidInput));
        assert_eq!(v.export(k2).unwrap().expose_secret(), &[8u8; 32]);
        let _ = w.generate_symmetric(16, Export::Never).unwrap();
    }

    #[test]
    fn kinds_are_separated() {
        let mut v = SecretVault::new().unwrap();
        let p = v.insert_password(b"correct horse").unwrap();
        assert!(v.ct_eq(p, b"correct horse").unwrap());
        assert!(!v.ct_eq(p, b"wrong").unwrap());
        assert_eq!(v.export(p).map(|_| ()), Err(Error::Unsupported));
        let n = v.with_secret(p, <[u8]>::len).unwrap();
        assert_eq!(n, 13);
        // Same slot, other kind: also rejected at runtime.
        let forged = SecretId::<Symmetric> {
            vault: p.vault,
            index: p.index,
            generation: p.generation,
            kind: PhantomData,
        };
        assert_eq!(
            v.hmac(forged, DigestAlgorithm::Sha256, b"x"),
            Err(Error::InvalidInput)
        );
    }

    #[test]
    fn aead_and_hkdf() {
        let mut v = SecretVault::new().unwrap();
        let root = v.generate_symmetric(32, Export::Never).unwrap();
        let k = v
            .hkdf(root, DigestAlgorithm::Sha256, b"sel", b"info", 32)
            .unwrap();
        for alg in [AeadAlgorithm::AesGcm, AeadAlgorithm::ChaCha20Poly1305] {
            let n = [3u8; 12];
            let c = v.seal(k, alg, &n, b"aad", b"bonjour").unwrap();
            assert_eq!(
                v.open(k, alg, &n, b"aad", &c).unwrap().expose_secret(),
                b"bonjour"
            );
            let mut bad = c.clone();
            bad[0] ^= 1;
            assert_eq!(
                v.open(k, alg, &n, b"aad", &bad).map(|_| ()),
                Err(Error::VerificationFailed)
            );
            // Random nonce: two seals of the same message differ.
            let (n1, c1) = v.seal_random(k, alg, b"aad", b"bonjour").unwrap();
            let (n2, c2) = v.seal_random(k, alg, b"aad", b"bonjour").unwrap();
            assert_ne!((n1, &c1), (n2, &c2));
            assert_eq!(
                v.open(k, alg, &n1, b"aad", &c1).unwrap().expose_secret(),
                b"bonjour"
            );
            // Wrong nonce length: refused.
            assert_eq!(
                v.seal(k, alg, &[], b"aad", b"x").map(|_| ()),
                Err(Error::InvalidLength)
            );
        }
        // Key sizes: AES-GCM 16 or 32 bytes only (no AES-192), ChaCha 32.
        for (len, aes_ok, chacha_ok) in [(16, true, false), (24, false, false), (32, true, true)] {
            let k = v.generate_symmetric(len, Export::Never).unwrap();
            for (alg, ok) in [
                (AeadAlgorithm::AesGcm, aes_ok),
                (AeadAlgorithm::ChaCha20Poly1305, chacha_ok),
            ] {
                let r = v.seal(k, alg, &[1; 12], b"", b"m");
                assert_eq!(r.is_ok(), ok, "{len} {alg:?}");
                if !ok {
                    assert_eq!(r, Err(Error::InvalidLength));
                    let sealed = [0u8; 17];
                    assert_eq!(
                        v.open(k, alg, &[1; 12], b"", &sealed).map(|_| ()),
                        Err(Error::InvalidLength)
                    );
                }
            }
        }
    }

    /// Verifies `sig` over `msg` with public key `pk` of `alg`.
    fn check(alg: SigningAlgorithm, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        use crate::curve448::Ed448PublicKey;
        use crate::curve25519::Ed25519PublicKey;
        use crate::ec::EcPublicKey;
        use crate::pqc::{MlDsaPublicKey, SlhDsaPublicKey};
        match alg {
            SigningAlgorithm::Ed25519 => Ed25519PublicKey::from_bytes(pk.try_into().unwrap())
                .verify(msg, sig.try_into().unwrap(), Ed25519Variant::Pure),
            SigningAlgorithm::Ed448 => Ed448PublicKey::from_bytes(pk.try_into().unwrap()).verify(
                msg,
                sig.try_into().unwrap(),
                Ed448Variant::Pure(&[]),
            ),
            SigningAlgorithm::EcdsaP256Sha256 | SigningAlgorithm::EcdsaP384Sha384 => {
                let (curve, h) = if alg == SigningAlgorithm::EcdsaP256Sha256 {
                    (EcCurve::P256, DigestAlgorithm::Sha256)
                } else {
                    (EcCurve::P384, DigestAlgorithm::Sha384)
                };
                let mut d = [0u8; 64];
                let n = crate::digest::hash(h, msg, &mut d).unwrap();
                let (r, s) = sig.split_at(sig.len() / 2);
                EcPublicKey::from_sec1(curve, pk)
                    .unwrap()
                    .verify(&d[..n], r, s)
            }
            SigningAlgorithm::MlDsa(p) => {
                MlDsaPublicKey::from_bytes(p, pk)
                    .unwrap()
                    .verify(msg, &[], sig)
            }
            SigningAlgorithm::SlhDsa(p) => {
                SlhDsaPublicKey::from_bytes(p, pk)
                    .unwrap()
                    .verify(msg, &[], sig)
            }
        }
    }

    #[test]
    fn signatures_verify() {
        let mut v = SecretVault::new().unwrap();
        for alg in [
            SigningAlgorithm::Ed25519,
            SigningAlgorithm::Ed448,
            SigningAlgorithm::EcdsaP256Sha256,
            SigningAlgorithm::EcdsaP384Sha384,
            SigningAlgorithm::MlDsa(MlDsaParams::MlDsa87),
            SigningAlgorithm::SlhDsa(SlhDsaParams::Sha2_128f),
        ] {
            let k = v.generate_signing(alg).unwrap();
            let sig = v.sign(k, b"message").unwrap();
            let pk = v.public_key(k).unwrap();
            check(alg, &pk, b"message", &sig).unwrap();
            assert!(check(alg, &pk, b"autre", &sig).is_err());
            assert_eq!(v.export(k).map(|_| ()), Err(Error::Unsupported));
        }
        // Imported, exportable key: export returns the same seed.
        let src = v.generate_signing(SigningAlgorithm::Ed25519).unwrap();
        let pk = v.public_key(src).unwrap();
        let mut w = SecretVault::new().unwrap();
        let seed = Ed25519PrivateKey::generate().unwrap().seed();
        let a = w
            .insert_signing(
                SigningAlgorithm::Ed25519,
                seed.expose_secret(),
                Export::Allowed,
            )
            .unwrap();
        let exported = w.export(a).unwrap();
        assert_eq!(exported.expose_secret(), seed.expose_secret());
        assert_ne!(w.public_key(a).unwrap(), pk);
        // Malformed key: rejected.
        assert!(
            w.insert_signing(SigningAlgorithm::Ed25519, &[1, 2, 3], Export::Never)
                .is_err()
        );
    }

    /// Every signing algorithm: a key imported with `insert_signing` is
    /// exported byte for byte (`Export::Allowed`), keeps the public key of
    /// the source key, signs verifiably; malformed keys are refused.
    #[test]
    fn insert_and_export_every_signing_algorithm() {
        let ed448 = Ed448PrivateKey::from_seed(&[7; 57]);
        let p256 = EcPrivateKey::generate(EcCurve::P256).unwrap();
        let p384 = EcPrivateKey::generate(EcCurve::P384).unwrap();
        let mldsa = MlDsaPrivateKey::generate(MlDsaParams::MlDsa44).unwrap();
        let slhdsa = SlhDsaPrivateKey::generate(SlhDsaParams::Shake128f).unwrap();
        let cases: [(SigningAlgorithm, SecretBytes, Vec<u8>); 5] = [
            (
                SigningAlgorithm::Ed448,
                SecretBytes::from_slice(ed448.seed().expose_secret()),
                ed448.public_key().to_bytes().to_vec(),
            ),
            (
                SigningAlgorithm::EcdsaP256Sha256,
                p256.d(),
                p256.public_key().to_sec1(false),
            ),
            (
                SigningAlgorithm::EcdsaP384Sha384,
                p384.d(),
                p384.public_key().to_sec1(false),
            ),
            (
                SigningAlgorithm::MlDsa(MlDsaParams::MlDsa44),
                mldsa.to_bytes(),
                mldsa.public_key().as_bytes().to_vec(),
            ),
            (
                SigningAlgorithm::SlhDsa(SlhDsaParams::Shake128f),
                slhdsa.to_bytes(),
                slhdsa.public_key().as_bytes().to_vec(),
            ),
        ];
        let mut v = SecretVault::new().unwrap();
        for (alg, sk, pk) in cases {
            let k = v
                .insert_signing(alg, sk.expose_secret(), Export::Allowed)
                .unwrap();
            assert_eq!(
                v.export(k).unwrap().expose_secret(),
                sk.expose_secret(),
                "{alg:?}"
            );
            assert_eq!(v.public_key(k).unwrap(), pk, "{alg:?}");
            let sig = v.sign(k, b"message").unwrap();
            check(alg, &pk, b"message", &sig).unwrap();
            // Not exportable when imported with `Export::Never`.
            let n = v
                .insert_signing(alg, sk.expose_secret(), Export::Never)
                .unwrap();
            assert_eq!(v.export(n).map(|_| ()), Err(Error::Unsupported));
            // Truncated key: refused (an ECDSA scalar is a big-endian
            // integer, a shorter encoding is a valid smaller scalar).
            let short = sk.expose_secret().get(1..).unwrap();
            let ecdsa = matches!(
                alg,
                SigningAlgorithm::EcdsaP256Sha256 | SigningAlgorithm::EcdsaP384Sha384
            );
            assert_eq!(
                v.insert_signing(alg, short, Export::Never).is_err(),
                !ecdsa,
                "{alg:?}"
            );
        }
    }
}
