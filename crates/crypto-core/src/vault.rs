//! Secret vault (decisions.md §1.23, §1.39): secrets stay inside; callers hold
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
//! # Encrypted mode
//!
//! [`SecretVault::encrypted`] (opt-in; [`SecretVault::new`] is unchanged)
//! keeps every stored secret encrypted in memory and decrypts it only for the
//! duration of one operation.
//!
//! - **Master seed**: 32 bytes from the DRBG, one per vault, in its own
//!   buffer (`sys::isolated`: outside the kernel's direct map through
//!   `memfd_secret` when the system allows it, locked memory otherwise),
//!   never exported nor persisted, wiped on drop.
//! - **Entry key**: HKDF-SHA-256 (RFC 5869) of the seed; `info` binds a
//!   domain label, the vault id, slot index, generation, kind, export policy
//!   and signature algorithm. Derived again for each operation, then wiped.
//! - **Encryption**: ChaCha20-Poly1305 (RFC 8439), with the same context and
//!   the clear public key as associated data. Preferred to AES-256-GCM: its
//!   only secret state is the 32-byte key (no expanded round keys nor GHASH
//!   table to build and wipe for one short message).
//! - **Nonce**: a (slot, generation) pair is used by at most one entry in the
//!   life of a vault (`remove` bumps the generation; a slot whose generation
//!   wraps is retired), so each key encrypts one plaintext and any nonce would
//!   do. The nonce is nevertheless random (96 bits, stored with the entry):
//!   after `fork()`, parent and child hold the same seed and could fill the
//!   same slot and generation with different secrets; the DRBG, reseeded
//!   after `fork()`, keeps their nonces distinct.
//! - **Signing keys** are stored as their compact encoding (seed or scalar;
//!   expanded key for an imported ML-DSA key, whose seed is unknown) and
//!   rebuilt per operation by the ordinary import functions, hence with the
//!   same validation. The pairwise test of a generated key runs once, at
//!   generation. The rebuilt public key must equal the stored one.
//!   `public_key` reads the clear copy and decrypts nothing.
//! - **Corruption** of an entry (bad tag, mismatched key pair) gives
//!   [`Error::FaultDetected`], distinct from the [`Error::VerificationFailed`]
//!   of a wrong MAC or ciphertext given by the caller, and nothing is
//!   released. `public_key` alone is not covered: it checks no tag.
//! - **Removal** wipes the ciphertext too: the seed could still decrypt it.
//!
//! What it protects against: a *partial* disclosure of the process memory
//! that misses the seed (out-of-bounds read, reused heap block, swapped page,
//! core dump, from which protected memory is excluded), and it reduces what
//! cold-boot remanence must recover intact to one 32-byte area, plus whatever
//! an operation in progress holds.
//!
//! What it does **not** protect against:
//!
//! - an attacker who reads the whole process memory (debugger, code execution
//!   in the process, full RAM image) gets the seed and the ciphertexts, hence
//!   the secrets;
//! - during an operation, the entry key, the plaintext and the rebuilt key
//!   object exist in memory, as in the ordinary mode; the closure of
//!   [`SecretVault::with_secret`] and the copies returned by
//!   [`SecretVault::export`] and [`SecretVault::open`] are the caller's;
//! - the seed is only as protected as its buffer: without effective memory
//!   locking it can be swapped or dumped like any other page;
//! - lengths, kinds, export policies, algorithms and public keys stay in
//!   clear (the length of a stored password is visible).
//!
//! `fork()`: a `memfd_secret` seed does not exist in a child process.
//! Operations on secrets return [`Error::Unsupported`] there; only `remove`,
//! `public_key`, `len` and `is_empty` work. Create a new vault in the child.
//! With the locked-memory fallback, the child has its own copy of the seed.
//!
//! **Hibernation**: the kernel refuses to hibernate while a `memfd_secret`
//! area exists, hence as long as an encrypted vault lives. This is one reason
//! why the mode is opt-in.
//!
//! Tests: module tests, run in both modes (revocation, generation, foreign
//! vault, kinds, operations); encrypted mode: equality with the ordinary
//! mode, tampering with each stored field, slot reuse and retirement, no
//! plaintext in the entry nor left on the stack.

use crate::Error;
use crate::aead::{AesGcm, ChaCha20Poly1305};
use crate::cipher::Aes;
use crate::curve448::{Ed448PrivateKey, Ed448Variant};
use crate::curve25519::{Ed25519PrivateKey, Ed25519Variant};
use crate::digest::DigestAlgorithm;
use crate::ec::{EcCurve, EcPrivateKey, EcdsaNonce};
use crate::pqc::{MlDsaParams, MlDsaPrivateKey, SlhDsaParams, SlhDsaPrivateKey};
use crate::secret::{SCRUB_MEDIUM, SecretArray, SecretBytes, scrubbed};
use crate::sys::isolated::IsolatedBuf;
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

/// Seals a copy of `plaintext` under `key` ([`SecretVault::seal`]).
fn aead_seal(
    alg: AeadAlgorithm,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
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

/// Opens `ciphertext ‖ tag` under `key` ([`SecretVault::open`]).
fn aead_open(
    alg: AeadAlgorithm,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    sealed: &[u8],
) -> Result<SecretBytes, Error> {
    aead_key_len(alg, key)?;
    let split = sealed.len().checked_sub(16).ok_or(Error::InvalidLength)?;
    let (ct, tag) = sealed.split_at(split);
    let mut buf = SecretBytes::from_slice(ct);
    match alg {
        AeadAlgorithm::AesGcm => {
            AesGcm::new(Aes::new(key)?).open_in_place(nonce, aad, buf.expose_secret_mut(), tag)?;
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

/// Signing private key.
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

impl SigningKey {
    /// Generates a key (with its pairwise test, where the primitive has one).
    fn generate(alg: SigningAlgorithm) -> Result<Self, Error> {
        Ok(match alg {
            SigningAlgorithm::Ed25519 => Self::Ed25519(Box::new(Ed25519PrivateKey::generate()?)),
            SigningAlgorithm::Ed448 => Self::Ed448(Box::new(Ed448PrivateKey::generate()?)),
            SigningAlgorithm::EcdsaP256Sha256 => {
                Self::Ec(Box::new(EcPrivateKey::generate(EcCurve::P256)?))
            }
            SigningAlgorithm::EcdsaP384Sha384 => {
                Self::Ec(Box::new(EcPrivateKey::generate(EcCurve::P384)?))
            }
            SigningAlgorithm::MlDsa(p) => Self::MlDsa(Box::new(MlDsaPrivateKey::generate(p)?)),
            SigningAlgorithm::SlhDsa(p) => Self::SlhDsa(Box::new(SlhDsaPrivateKey::generate(p)?)),
        })
    }

    /// Validates and imports the serialized form ([`Self::to_bytes`]).
    fn import(alg: SigningAlgorithm, private: &[u8]) -> Result<Self, Error> {
        Ok(match alg {
            SigningAlgorithm::Ed25519 => {
                let s: &[u8; 32] = private.try_into().map_err(|_| Error::InvalidLength)?;
                Self::Ed25519(Box::new(Ed25519PrivateKey::from_seed(s)))
            }
            SigningAlgorithm::Ed448 => {
                let s: &[u8; 57] = private.try_into().map_err(|_| Error::InvalidLength)?;
                Self::Ed448(Box::new(Ed448PrivateKey::from_seed(s)))
            }
            SigningAlgorithm::EcdsaP256Sha256 => {
                Self::Ec(Box::new(EcPrivateKey::from_bytes(EcCurve::P256, private)?))
            }
            SigningAlgorithm::EcdsaP384Sha384 => {
                Self::Ec(Box::new(EcPrivateKey::from_bytes(EcCurve::P384, private)?))
            }
            SigningAlgorithm::MlDsa(p) => {
                Self::MlDsa(Box::new(MlDsaPrivateKey::from_bytes(p, private)?))
            }
            SigningAlgorithm::SlhDsa(p) => {
                Self::SlhDsa(Box::new(SlhDsaPrivateKey::from_bytes(p, private)?))
            }
        })
    }

    /// Serialized private key, as exported.
    fn to_bytes(&self) -> SecretBytes {
        match self {
            Self::Ed25519(k) => SecretBytes::from_slice(k.seed().expose_secret()),
            Self::Ed448(k) => SecretBytes::from_slice(k.seed().expose_secret()),
            Self::Ec(k) => k.d(),
            Self::MlDsa(k) => k.to_bytes(),
            Self::SlhDsa(k) => k.to_bytes(),
        }
    }

    /// Smallest private encoding, read back by [`Self::from_compact`]: the
    /// serialized form, or the 32-byte seed of an ML-DSA key when known.
    fn to_compact(&self) -> SecretBytes {
        if let Self::MlDsa(k) = self
            && let Some(seed) = k.seed()
        {
            return SecretBytes::from_slice(seed.expose_secret());
        }
        self.to_bytes()
    }

    /// Rebuilds a key from [`Self::to_compact`]. The two ML-DSA forms differ
    /// by their (authenticated) length.
    fn from_compact(alg: SigningAlgorithm, private: &[u8]) -> Result<Self, Error> {
        if let SigningAlgorithm::MlDsa(p) = alg
            && let Ok(seed) = <&[u8; 32]>::try_from(private)
        {
            return Ok(Self::MlDsa(Box::new(MlDsaPrivateKey::from_seed(p, seed))));
        }
        Self::import(alg, private)
    }

    /// Public key, `crypto-core` raw encoding.
    fn public_key(&self) -> Vec<u8> {
        match self {
            Self::Ed25519(k) => k.public_key().to_bytes().to_vec(),
            Self::Ed448(k) => k.public_key().to_bytes().to_vec(),
            Self::Ec(k) => k.public_key().to_sec1(false),
            Self::MlDsa(k) => k.public_key().as_bytes().to_vec(),
            Self::SlhDsa(k) => k.public_key().as_bytes().to_vec(),
        }
    }

    /// Signs `msg`.
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
        match self {
            Self::Ed25519(k) => Ok(k.sign(msg, Ed25519Variant::Pure)?.to_vec()),
            Self::Ed448(k) => Ok(k.sign(msg, Ed448Variant::Pure(&[]))?.to_vec()),
            Self::Ec(k) => {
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
            Self::MlDsa(k) => k.sign(msg, &[], false),
            Self::SlhDsa(k) => k.sign(msg, &[], false),
        }
    }
}

/// Secret handed to [`SecretVault::put`].
enum Secret {
    /// Bytes (symmetric key, password).
    Bytes(SecretBytes),
    /// Signing key and its algorithm.
    Signing(SigningAlgorithm, SigningKey),
}

/// Slot content.
enum Entry {
    /// Bytes (symmetric key, password).
    Bytes(SecretBytes),
    /// Signing key.
    Signing(SigningKey),
    /// Encrypted secret (encrypted mode).
    Sealed(SealedEntry),
}

/// Clear part of a signing entry in encrypted mode.
struct SigningInfo {
    /// Algorithm.
    alg: SigningAlgorithm,
    /// Public key, `crypto-core` raw encoding.
    public: Vec<u8>,
}

/// Secret encrypted under a key derived from the master seed.
struct SealedEntry {
    /// Signing key data; `None` for bytes.
    signing: Option<SigningInfo>,
    /// Random nonce.
    nonce: [u8; 12],
    /// Ciphertext.
    ct: Box<[u8]>,
    /// Authentication tag.
    tag: [u8; 16],
}

impl Drop for SealedEntry {
    fn drop(&mut self) {
        // The live master seed could still decrypt a leftover copy.
        self.wipe();
    }
}

impl SealedEntry {
    /// Wipes the ciphertext.
    fn wipe(&mut self) {
        crate::sys::zeroize_bytes(&mut self.ct);
    }
}

/// Domain label of the entry keys.
const LABEL: &[u8; 24] = b"OpenTLS vault entry v1\0\0";
/// Length of [`Context::encode`].
const CONTEXT_LEN: usize = LABEL.len() + 8 + 4 + 4 + 4;

/// What an entry key and tag are bound to.
#[derive(Clone, Copy)]
struct Context {
    /// Vault id.
    vault: u64,
    /// Slot.
    index: u32,
    /// Slot generation.
    generation: u32,
    /// Kind.
    kind: Tag,
    /// Export policy.
    export: Export,
}

impl Context {
    /// Fixed-length encoding, injective in every field and in the algorithm.
    fn encode(self, alg: Option<SigningAlgorithm>) -> [u8; CONTEXT_LEN] {
        let kind = match self.kind {
            Tag::Symmetric => 1,
            Tag::Signing => 2,
            Tag::Password => 3,
        };
        let export = match self.export {
            Export::Never => 0,
            Export::Allowed => 1,
        };
        let (family, params) = match alg {
            None => (0, 0),
            Some(SigningAlgorithm::Ed25519) => (1, 0),
            Some(SigningAlgorithm::Ed448) => (2, 0),
            Some(SigningAlgorithm::EcdsaP256Sha256) => (3, 0),
            Some(SigningAlgorithm::EcdsaP384Sha384) => (4, 0),
            Some(SigningAlgorithm::MlDsa(p)) => (5, p as u8),
            Some(SigningAlgorithm::SlhDsa(p)) => (6, p as u8),
        };
        let mut out = [0u8; CONTEXT_LEN];
        let fields = LABEL
            .iter()
            .copied()
            .chain(self.vault.to_be_bytes())
            .chain(self.index.to_be_bytes())
            .chain(self.generation.to_be_bytes())
            .chain([kind, export, family, params]);
        for (o, b) in out.iter_mut().zip(fields) {
            *o = b;
        }
        out
    }
}

/// Master seed of an encrypted vault (32 random bytes, never exported).
struct Master(IsolatedBuf);

impl Master {
    /// Fresh random seed.
    fn generate() -> Result<Self, Error> {
        let mut seed = IsolatedBuf::new(32)?;
        seed.with_mut(crate::rand::priv_bytes)??;
        Ok(Self(seed))
    }

    /// Key of the entry described by `info`.
    fn entry_key(&self, info: &[u8]) -> Result<SecretArray<32>, Error> {
        let mut key = SecretArray::zeroed();
        self.0.with(|seed| {
            crate::kdf::hkdf(
                DigestAlgorithm::Sha256,
                &[],
                seed,
                info,
                key.expose_secret_mut(),
            )
        })??;
        Ok(key)
    }

    /// Encrypts `secret` for the slot described by `ctx`.
    fn seal(&self, ctx: Context, secret: Secret) -> Result<SealedEntry, Error> {
        let (mut buf, signing) = match secret {
            Secret::Bytes(b) => (b, None),
            Secret::Signing(alg, key) => {
                let public = key.public_key();
                let mut compact = None;
                scrubbed::<SCRUB_MEDIUM, _>(|| {
                    compact = Some(key.to_compact());
                    drop(key);
                });
                let compact = compact.ok_or(Error::InvalidInput)?;
                (compact, Some(SigningInfo { alg, public }))
            }
        };
        let (info, aad) = bind(ctx, signing.as_ref());
        let mut nonce = [0u8; 12];
        crate::rand::bytes(&mut nonce)?;
        let mut tag = [0u8; 16];
        self.crypt(&info, |cipher| {
            // In place in protected memory: only the ciphertext is copied out.
            tag = cipher.seal_in_place(&nonce, &aad, buf.expose_secret_mut())?;
            Ok(())
        })?;
        Ok(SealedEntry {
            signing,
            nonce,
            ct: buf.expose_secret().into(),
            tag,
        })
    }

    /// Decrypts `e`, read from the slot described by `ctx`, into protected
    /// memory; [`Error::FaultDetected`] if the entry was altered.
    fn open(&self, ctx: Context, e: &SealedEntry) -> Result<SecretBytes, Error> {
        let (info, aad) = bind(ctx, e.signing.as_ref());
        let mut buf = SecretBytes::from_slice(&e.ct);
        self.crypt(&info, |cipher| {
            cipher
                .open_in_place(&e.nonce, &aad, buf.expose_secret_mut(), &e.tag)
                .map_err(|e| match e {
                    Error::VerificationFailed => Error::FaultDetected,
                    e => e,
                })
        })?;
        Ok(buf)
    }

    /// Runs `f` with the cipher of the entry described by `info`, then scrubs
    /// the stack. `f` hands its results over through its captures: see
    /// [`scrubbed`] for why nothing larger than an error is returned.
    fn crypt(
        &self,
        info: &[u8],
        f: impl FnOnce(&ChaCha20Poly1305) -> Result<(), Error>,
    ) -> Result<(), Error> {
        scrubbed::<SCRUB_MEDIUM, _>(|| {
            let key = self.entry_key(info)?;
            f(&ChaCha20Poly1305::new(key.expose_secret()))
        })
    }
}

/// HKDF `info` and associated data of an entry: the context, followed in the
/// associated data by the public key (last field, hence unambiguous).
fn bind(ctx: Context, signing: Option<&SigningInfo>) -> ([u8; CONTEXT_LEN], Vec<u8>) {
    let info = ctx.encode(signing.map(|s| s.alg));
    let mut aad = info.to_vec();
    if let Some(s) = signing {
        aad.extend_from_slice(&s.public);
    }
    (info, aad)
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
    /// Master seed (encrypted mode).
    master: Option<Master>,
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
        Self::with_master(None)
    }

    /// Empty vault whose secrets stay encrypted in memory outside operations
    /// (encrypted mode, module documentation: guarantees and limits).
    ///
    /// Same operations and results as [`SecretVault::new`]; each one costs a
    /// key derivation and a decryption more, and signing rebuilds the key
    /// object. Operations can additionally return [`Error::FaultDetected`] if
    /// the stored entry was altered, and [`Error::Unsupported`] in a forked
    /// child. While the vault lives, the machine may refuse to hibernate.
    ///
    /// # Errors
    ///
    /// Random generator unavailable; seed buffer unavailable.
    pub fn encrypted() -> Result<Self, Error> {
        Self::with_master(Some(Master::generate()?))
    }

    /// Empty vault, encrypted if `master` is present.
    fn with_master(master: Option<Master>) -> Result<Self, Error> {
        let mut id = [0u8; 8];
        crate::rand::bytes(&mut id)?;
        Ok(Self {
            id: u64::from_le_bytes(id),
            slots: Vec::new(),
            free: Vec::new(),
            master,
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

    /// Stores a secret. On error the vault is unchanged.
    fn put<K: Kind>(&mut self, secret: Secret, export: Export) -> Result<SecretId<K>, Error> {
        let (index, generation) = if let Some(&i) = self.free.last() {
            (i, self.slot(i)?.generation)
        } else {
            if self.slots.len() >= MAX_ENTRIES {
                return Err(Error::InvalidInput);
            }
            let i = u32::try_from(self.slots.len()).map_err(|_| Error::InvalidInput)?;
            (i, 0)
        };
        let id = SecretId {
            vault: self.id,
            index,
            generation,
            kind: PhantomData,
        };
        let entry = match (&self.master, secret) {
            (Some(m), secret) => Entry::Sealed(m.seal(Self::context(id, export), secret)?),
            (None, Secret::Bytes(b)) => Entry::Bytes(b),
            (None, Secret::Signing(_, k)) => Entry::Signing(k),
        };
        let entry = Some((entry, export, K::TAG));
        if self.free.pop().is_some() {
            self.slot_mut(index)?.entry = entry;
        } else {
            self.slots.push(Slot { generation, entry });
        }
        Ok(id)
    }

    /// Slot `index`.
    fn slot(&self, index: u32) -> Result<&Slot, Error> {
        self.slots
            .get(usize::try_from(index).map_err(|_| Error::InvalidInput)?)
            .ok_or(Error::InvalidInput)
    }

    /// Slot `index`, writable.
    fn slot_mut(&mut self, index: u32) -> Result<&mut Slot, Error> {
        self.slots
            .get_mut(usize::try_from(index).map_err(|_| Error::InvalidInput)?)
            .ok_or(Error::InvalidInput)
    }

    /// Entry of a valid handle (right vault, generation and kind).
    fn get<K: Kind>(&self, id: SecretId<K>) -> Result<(&Entry, Export), Error> {
        if id.vault != self.id {
            return Err(Error::InvalidInput);
        }
        let slot = self.slot(id.index)?;
        match &slot.entry {
            Some((e, x, tag)) if slot.generation == id.generation && *tag == K::TAG => Ok((e, *x)),
            _ => Err(Error::InvalidInput),
        }
    }

    /// Context of the entry `id`.
    fn context<K: Kind>(id: SecretId<K>, export: Export) -> Context {
        Context {
            vault: id.vault,
            index: id.index,
            generation: id.generation,
            kind: K::TAG,
            export,
        }
    }

    /// Decrypts entry `e` of handle `id`.
    fn unseal<K: Kind>(
        &self,
        id: SecretId<K>,
        export: Export,
        e: &SealedEntry,
    ) -> Result<SecretBytes, Error> {
        let master = self.master.as_ref().ok_or(Error::InvalidInput)?;
        master.open(Self::context(id, export), e)
    }

    /// Runs `f` on the bytes of a valid handle (decrypted for the duration of
    /// `f` in encrypted mode).
    fn with_bytes<K: Kind, R>(
        &self,
        id: SecretId<K>,
        f: impl FnOnce(&[u8]) -> Result<R, Error>,
    ) -> Result<R, Error> {
        match self.get(id)? {
            (Entry::Bytes(b), _) => f(b.expose_secret()),
            (Entry::Sealed(e), x) if e.signing.is_none() => {
                f(self.unseal(id, x, e)?.expose_secret())
            }
            _ => Err(Error::InvalidInput),
        }
    }

    /// Runs `f` on a signing key (rebuilt for the duration of `f` in
    /// encrypted mode).
    fn with_signing<K: Kind, R>(
        &self,
        id: SecretId<K>,
        f: impl FnOnce(&SigningKey) -> Result<R, Error>,
    ) -> Result<R, Error> {
        match self.get(id)? {
            (Entry::Signing(k), _) => f(k),
            (Entry::Sealed(e), x) => {
                let info = e.signing.as_ref().ok_or(Error::InvalidInput)?;
                let private = self.unseal(id, x, e)?;
                // Stack wiped on exit: the key object is built there before
                // it moves to the heap.
                let mut key = None;
                scrubbed::<SCRUB_MEDIUM, _>(|| {
                    key = Some(SigningKey::from_compact(info.alg, private.expose_secret())?);
                    Ok::<_, Error>(())
                })?;
                drop(private);
                let key = key.ok_or(Error::InvalidInput)?;
                // Fault countermeasure: signing with a mismatched pair could
                // reveal the private key (public values, ordinary comparison).
                if key.public_key() != info.public {
                    return Err(Error::FaultDetected);
                }
                f(&key)
            }
            (Entry::Bytes(_), _) => Err(Error::InvalidInput),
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
        self.put(Secret::Bytes(SecretBytes::from_slice(key)), export)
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
        self.put(Secret::Bytes(k), export)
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
            Secret::Bytes(SecretBytes::from_slice(password)),
            Export::Never,
        )
    }

    /// Generates a signing key.
    ///
    /// # Errors
    ///
    /// Randomness unavailable; vault full.
    pub fn generate_signing(&mut self, alg: SigningAlgorithm) -> Result<SecretId<Signing>, Error> {
        let key = SigningKey::generate(alg)?;
        self.put(Secret::Signing(alg, key), Export::Never)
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
        let key = SigningKey::import(alg, private)?;
        self.put(Secret::Signing(alg, key), export)
    }

    /// Removes (wipes) a secret; its handle becomes invalid.
    ///
    /// # Errors
    ///
    /// Invalid handle (other vault, already removed, other kind).
    pub fn remove<K: Kind>(&mut self, id: SecretId<K>) -> Result<(), Error> {
        self.get(id)?;
        let slot = self.slot_mut(id.index)?;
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
        self.with_signing(id, |k| k.sign(msg))
    }

    /// Public key of a signing key, in `crypto-core` raw encoding (32 / 57
    /// bytes for EdDSA, uncompressed SEC 1 point, ML-DSA / SLH-DSA key).
    ///
    /// # Errors
    ///
    /// Invalid handle.
    pub fn public_key(&self, id: SecretId<Signing>) -> Result<Vec<u8>, Error> {
        match self.get(id)? {
            (Entry::Signing(k), _) => Ok(k.public_key()),
            (
                Entry::Sealed(SealedEntry {
                    signing: Some(s), ..
                }),
                _,
            ) => Ok(s.public.clone()),
            _ => Err(Error::InvalidInput),
        }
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
        let mut m = self.with_bytes(id, |key| crate::mac::HmacAny::new(alg, key))?;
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
        let mut m = self.with_bytes(id, |key| crate::mac::HmacAny::new(alg, key))?;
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
        self.with_bytes(id, |key| {
            crate::kdf::hkdf(alg, salt, key, info, okm.expose_secret_mut())
        })?;
        self.put(Secret::Bytes(okm), Export::Never)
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
        self.with_bytes(id, |key| aead_seal(alg, key, nonce, aad, plaintext))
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
        self.with_bytes(id, |key| aead_open(alg, key, nonce, aad, sealed))
    }

    /// Compares a secret (password, key) with `candidate` in constant time.
    ///
    /// # Errors
    ///
    /// Invalid handle.
    pub fn ct_eq<K: Kind>(&self, id: SecretId<K>, candidate: &[u8]) -> Result<bool, Error> {
        self.with_bytes(id, |b| Ok(crate::ct::eq(b, candidate)))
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
        self.with_bytes(id, |b| Ok(f(b)))
    }

    /// Exports a copy of a secret stored as exportable (symmetric bytes, or
    /// the serialized form of a signing key).
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`]: secret not exportable; invalid handle.
    pub fn export<K: Kind>(&self, id: SecretId<K>) -> Result<SecretBytes, Error> {
        if self.get(id)?.1 != Export::Allowed {
            return Err(Error::Unsupported);
        }
        if K::TAG == Tag::Signing {
            self.with_signing(id, |k| Ok(k.to_bytes()))
        } else {
            self.with_bytes(id, |b| Ok(SecretBytes::from_slice(b)))
        }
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

    /// Vault constructor.
    type Mode = fn() -> Result<SecretVault, Error>;
    /// Ordinary and encrypted modes: same tests.
    const MODES: [Mode; 2] = [SecretVault::new, SecretVault::encrypted];

    /// Every signing algorithm.
    fn algorithms() -> Vec<SigningAlgorithm> {
        use SlhDsaParams as S;
        let mut v = vec![
            SigningAlgorithm::Ed25519,
            SigningAlgorithm::Ed448,
            SigningAlgorithm::EcdsaP256Sha256,
            SigningAlgorithm::EcdsaP384Sha384,
        ];
        v.extend(
            [
                MlDsaParams::MlDsa44,
                MlDsaParams::MlDsa65,
                MlDsaParams::MlDsa87,
            ]
            .map(SigningAlgorithm::MlDsa),
        );
        v.extend(
            [
                S::Sha2_128s,
                S::Sha2_128f,
                S::Sha2_192s,
                S::Sha2_192f,
                S::Sha2_256s,
                S::Sha2_256f,
                S::Shake128s,
                S::Shake128f,
                S::Shake192s,
                S::Shake192f,
                S::Shake256s,
                S::Shake256f,
            ]
            .map(SigningAlgorithm::SlhDsa),
        );
        v
    }

    /// Encrypted entry of slot `i`, for tampering.
    fn sealed(v: &mut SecretVault, i: usize) -> &mut SealedEntry {
        match v.slots[i].entry.as_mut().unwrap() {
            (Entry::Sealed(e), _, _) => e,
            _ => panic!("entry stored in clear"),
        }
    }

    /// The deterministic operations give the same results and the same errors
    /// in both modes.
    #[test]
    fn encrypted_mode_matches_ordinary_mode() {
        let sha = DigestAlgorithm::Sha256;
        let runs = MODES.map(|new| {
            let mut out: Vec<Result<Vec<u8>, Error>> = Vec::new();
            let mut v = new().unwrap();
            for len in [1usize, 16, 24, 32, 1024] {
                let key: Vec<u8> = (0..len).map(|i| (i * 7 + 1) as u8).collect();
                let k = v.insert_symmetric(&key, Export::Allowed).unwrap();
                let mac = v.hmac(k, DigestAlgorithm::Sha512, b"data");
                let good = mac.clone().unwrap();
                for tag in [&good[..], &good[1..], b""] {
                    let r = v.hmac_verify(k, DigestAlgorithm::Sha512, b"data", tag);
                    out.push(r.map(|()| Vec::new()));
                }
                out.push(mac);
                out.push(v.hmac(k, DigestAlgorithm::Shake128, b"data"));
                for alg in [AeadAlgorithm::AesGcm, AeadAlgorithm::ChaCha20Poly1305] {
                    let c = v.seal(k, alg, &[5; 12], b"aad", b"plaintext");
                    if let Ok(c) = &c {
                        let p = v.open(k, alg, &[5; 12], b"aad", c);
                        out.push(p.map(|p| p.expose_secret().to_vec()));
                    }
                    out.push(c);
                    for short in [&[0u8; 15][..], &[0; 16], &[0; 40]] {
                        let p = v.open(k, alg, &[5; 12], b"aad", short);
                        out.push(p.map(|p| p.expose_secret().to_vec()));
                    }
                    out.push(v.seal(k, alg, &[5; 11], b"aad", b"plaintext"));
                }
                let d = v.hkdf(k, sha, b"salt", b"info", 48).unwrap();
                out.push(v.with_secret(d, <[u8]>::to_vec));
                out.push(v.export(d).map(|b| b.expose_secret().to_vec()));
                out.push(v.export(k).map(|b| b.expose_secret().to_vec()));
                for bad in [0, 1025] {
                    out.push(v.hkdf(k, sha, b"", b"", bad).map(|_| Vec::new()));
                    let g = v.generate_symmetric(bad, Export::Never);
                    out.push(g.map(|_| Vec::new()));
                    let i = v.insert_symmetric(&vec![1; bad], Export::Never);
                    out.push(i.map(|_| Vec::new()));
                }
                out.push(v.ct_eq(k, &key).map(|b| vec![u8::from(b)]));
                out.push(v.ct_eq(k, b"other").map(|b| vec![u8::from(b)]));
            }
            for len in [0usize, 9, 4096, 4097] {
                match v.insert_password(&vec![0x61; len]) {
                    Ok(p) => out.push(v.with_secret(p, <[u8]>::to_vec)),
                    Err(e) => out.push(Err(e)),
                }
            }
            for (alg, len) in [
                (SigningAlgorithm::Ed25519, 32),
                (SigningAlgorithm::Ed448, 57),
                (SigningAlgorithm::EcdsaP256Sha256, 32),
                (SigningAlgorithm::EcdsaP256Sha256, 5),
                (SigningAlgorithm::EcdsaP384Sha384, 48),
                // A 32-byte seed is not the serialized form of this key.
                (SigningAlgorithm::MlDsa(MlDsaParams::MlDsa44), 32),
            ] {
                let k = match v.insert_signing(alg, &vec![0x37; len], Export::Allowed) {
                    Ok(k) => k,
                    Err(e) => {
                        out.push(Err(e));
                        continue;
                    }
                };
                out.push(v.public_key(k));
                out.push(v.export(k).map(|b| b.expose_secret().to_vec()));
                // Bytes of a signing key: refused.
                out.push(v.with_secret(k, <[u8]>::to_vec));
                out.push(v.ct_eq(k, b"x").map(|b| vec![u8::from(b)]));
                if matches!(alg, SigningAlgorithm::Ed25519 | SigningAlgorithm::Ed448) {
                    out.push(v.sign(k, b"message"));
                }
            }
            for bad in [&[0u8; 32][..], &[0xff; 32]] {
                let r = v.insert_signing(SigningAlgorithm::EcdsaP256Sha256, bad, Export::Never);
                out.push(r.map(|_| Vec::new()));
            }
            out
        });
        assert_eq!(runs[0], runs[1]);
        assert!(runs[0].iter().any(Result::is_ok) && runs[0].iter().any(Result::is_err));
    }

    /// Generated keys of every algorithm sign verifiably from the compact
    /// form, twice in a row (SLH-DSA: the fast sets; the others only differ by
    /// parameters).
    #[test]
    fn encrypted_mode_signs_with_every_algorithm() {
        let mut v = SecretVault::encrypted().unwrap();
        for alg in algorithms() {
            if let SigningAlgorithm::SlhDsa(p) = alg
                && !matches!(p, SlhDsaParams::Sha2_128f | SlhDsaParams::Shake128f)
            {
                continue;
            }
            let k = v.generate_signing(alg).unwrap();
            let pk = v.public_key(k).unwrap();
            for msg in [&b"one"[..], b"two"] {
                check(alg, &pk, msg, &v.sign(k, msg).unwrap()).unwrap();
            }
            if let SigningAlgorithm::MlDsa(_) = alg {
                assert_eq!(sealed(&mut v, k.index as usize).ct.len(), 32, "seed form");
            }
        }
    }

    /// Any altered field of a stored entry is refused; restoring it works.
    #[test]
    fn tampering_is_detected() {
        let fail = Err(Error::FaultDetected);
        let mut v = SecretVault::encrypted().unwrap();
        let k = v.insert_symmetric(&[7; 32], Export::Never).unwrap();
        let s = v
            .insert_signing(SigningAlgorithm::Ed25519, &[9; 32], Export::Never)
            .unwrap();
        let mac = |v: &SecretVault| v.hmac(k, DigestAlgorithm::Sha256, b"x").map(|_| ());
        let sign = |v: &SecretVault| v.sign(s, b"x").map(|_| ());
        for i in 0..32 {
            sealed(&mut v, 0).ct[i] ^= 1;
            sealed(&mut v, 1).ct[i] ^= 0x80;
            assert_eq!((mac(&v), sign(&v)), (fail, fail));
            sealed(&mut v, 0).ct[i] ^= 1;
            sealed(&mut v, 1).ct[i] ^= 0x80;
        }
        for i in 0..16 {
            sealed(&mut v, 0).tag[i] ^= 4;
            assert_eq!(mac(&v), fail);
            sealed(&mut v, 0).tag[i] ^= 4;
        }
        for i in 0..12 {
            sealed(&mut v, 0).nonce[i] ^= 4;
            assert_eq!(mac(&v), fail);
            sealed(&mut v, 0).nonce[i] ^= 4;
        }
        // Truncated ciphertext.
        let full = core::mem::take(&mut sealed(&mut v, 0).ct);
        sealed(&mut v, 0).ct = full[..31].into();
        assert_eq!(mac(&v), fail);
        sealed(&mut v, 0).ct = full;
        // Every other operation on a corrupted entry fails the same way and
        // `with_secret` does not run its closure.
        sealed(&mut v, 0).tag[0] ^= 1;
        let aes = AeadAlgorithm::AesGcm;
        assert_eq!(v.seal(k, aes, &[0; 12], b"", b"m").map(|_| ()), fail);
        assert_eq!(v.open(k, aes, &[0; 12], b"", &[0; 20]).map(|_| ()), fail);
        assert_eq!(v.ct_eq(k, &[7; 32]).map(|_| ()), fail);
        assert_eq!(v.with_secret(k, |_| panic!("released")), fail);
        let before = v.len();
        let d = v.hkdf(k, DigestAlgorithm::Sha256, b"", b"", 32);
        assert_eq!((d.map(|_| ()), v.len()), (fail, before));
        sealed(&mut v, 0).tag[0] ^= 1;
        // Public key and algorithm.
        let info = |v: &mut SecretVault, f: fn(&mut SigningInfo)| {
            f(sealed(v, 1).signing.as_mut().unwrap());
        };
        info(&mut v, |i| i.public[0] ^= 1);
        assert_eq!(sign(&v), fail);
        info(&mut v, |i| i.public[0] ^= 1);
        info(&mut v, |i| i.alg = SigningAlgorithm::EcdsaP256Sha256);
        assert_eq!(sign(&v), fail);
        info(&mut v, |i| i.alg = SigningAlgorithm::Ed25519);
        // Export policy: flipping it does not unlock the export.
        v.slots[0].entry.as_mut().unwrap().1 = Export::Allowed;
        assert_eq!(v.export(k).map(|_| ()), fail);
        v.slots[0].entry.as_mut().unwrap().1 = Export::Never;
        // Kind, with a handle forged to match.
        v.slots[0].entry.as_mut().unwrap().2 = Tag::Password;
        let forged = SecretId::<Password> {
            vault: k.vault,
            index: 0,
            generation: 0,
            kind: PhantomData,
        };
        assert_eq!(v.ct_eq(forged, b"").map(|_| ()), fail);
        v.slots[0].entry.as_mut().unwrap().2 = Tag::Symmetric;
        // Generation, vault id, slot (entry moved elsewhere).
        v.slots[0].generation = 1;
        let next = SecretId { generation: 1, ..k };
        assert_eq!(v.ct_eq(next, b"").map(|_| ()), fail);
        v.slots[0].generation = 0;
        v.id ^= 1;
        let other = SecretId { vault: v.id, ..k };
        assert_eq!(v.ct_eq(other, b"").map(|_| ()), fail);
        v.id ^= 1;
        v.slots.swap(0, 1);
        let moved = SecretId { index: 1, ..k };
        assert_eq!(v.ct_eq(moved, b"").map(|_| ()), fail);
        v.slots.swap(0, 1);
        // Master seed.
        let flip = |v: &mut SecretVault| {
            let m = v.master.as_mut().unwrap();
            m.0.with_mut(|b| b[31] ^= 1).unwrap();
        };
        flip(&mut v);
        assert_eq!((mac(&v), sign(&v)), (fail, fail));
        flip(&mut v);
        assert_eq!((mac(&v), sign(&v)), (Ok(()), Ok(())));
    }

    /// An authentic entry whose private key does not match its public key is
    /// refused after the rebuild.
    #[test]
    fn mismatched_key_pair_is_refused() {
        let mut v = SecretVault::encrypted().unwrap();
        let alg = SigningAlgorithm::Ed25519;
        let k = v.insert_signing(alg, &[1; 32], Export::Never).unwrap();
        // Sealed again by hand with the private key of another pair.
        let ctx = SecretVault::context(k, Export::Never);
        let public = v.public_key(k).unwrap();
        let info = SigningInfo { alg, public };
        let (hkdf_info, aad) = bind(ctx, Some(&info));
        let key = v.master.as_ref().unwrap().entry_key(&hkdf_info).unwrap();
        let mut ct = [2u8; 32];
        let tag = ChaCha20Poly1305::new(key.expose_secret())
            .seal_in_place(&[0; 12], &aad, &mut ct)
            .unwrap();
        *sealed(&mut v, 0) = SealedEntry {
            signing: Some(info),
            nonce: [0; 12],
            ct: ct.into(),
            tag,
        };
        assert_eq!(v.sign(k, b"x"), Err(Error::FaultDetected));
    }

    /// Key separation: the context encoding changes with every field, and all
    /// algorithms are distinct.
    #[test]
    fn contexts_are_distinct() {
        let base = Context {
            vault: 1,
            index: 2,
            generation: 3,
            kind: Tag::Signing,
            export: Export::Never,
        };
        let mut seen = std::collections::HashSet::new();
        for ctx in [
            base,
            Context { vault: 2, ..base },
            Context { index: 3, ..base },
            Context {
                generation: 2,
                ..base
            },
            Context {
                kind: Tag::Symmetric,
                ..base
            },
            Context {
                kind: Tag::Password,
                ..base
            },
            Context {
                export: Export::Allowed,
                ..base
            },
        ] {
            assert!(seen.insert(ctx.encode(None)));
        }
        for alg in algorithms() {
            assert!(seen.insert(base.encode(Some(alg))), "{alg:?}");
        }
    }

    /// A reused slot gets another key and nonce; an entry of the previous
    /// generation put back is refused; a slot whose generation wraps is never
    /// reused.
    #[test]
    fn slots_never_reuse_a_key() {
        for new in MODES {
            let mut v = new().unwrap();
            let a = v.insert_symmetric(&[7; 32], Export::Never).unwrap();
            let encrypted = v.master.is_some();
            let old = encrypted.then(|| {
                let e = sealed(&mut v, 0);
                SealedEntry {
                    signing: None,
                    nonce: e.nonce,
                    ct: e.ct.clone(),
                    tag: e.tag,
                }
            });
            v.remove(a).unwrap();
            let b = v.insert_symmetric(&[7; 32], Export::Never).unwrap();
            assert_eq!((b.index, b.generation), (0, 1));
            if let Some(old) = old {
                let e = sealed(&mut v, 0);
                assert!(e.nonce != old.nonce && e.ct != old.ct);
                *e = old;
                assert_eq!(v.ct_eq(b, &[7; 32]), Err(Error::FaultDetected));
                // Same seed and same context (as after a fork): the nonces
                // still differ.
                let ctx = SecretVault::context(b, Export::Never);
                let m = v.master.as_ref().unwrap();
                let [x, y] = [0; 2].map(|_| {
                    let s = Secret::Bytes(SecretBytes::from_slice(&[7; 32]));
                    m.seal(ctx, s).unwrap()
                });
                assert!(x.nonce != y.nonce && x.ct != y.ct);
            }
            v.slots[0].generation = u32::MAX;
            let last = SecretId {
                generation: u32::MAX,
                ..b
            };
            v.remove(last).unwrap();
            let c = v.insert_symmetric(&[8; 32], Export::Never).unwrap();
            assert_eq!((c.index, c.generation), (1, 0));
            assert!(v.ct_eq(c, &[8; 32]).unwrap());
        }
    }

    /// The entry limit is the same in both modes, and a refused insertion
    /// changes nothing.
    #[test]
    fn vault_size_is_bounded() {
        for new in MODES {
            let mut v = new().unwrap();
            v.slots.resize_with(MAX_ENTRIES, || Slot {
                generation: 0,
                entry: None,
            });
            let r = v.insert_symmetric(&[1; 32], Export::Never);
            assert_eq!(r.map(|_| ()), Err(Error::InvalidInput));
            assert_eq!(v.slots.len(), MAX_ENTRIES);
            v.free.push(5);
            let k = v.insert_symmetric(&[1; 32], Export::Never).unwrap();
            assert_eq!(k.index, 5);
            assert!(v.insert_password(b"x").is_err());
        }
    }

    /// In encrypted mode no 4-byte window of the secret is stored; a dropped
    /// entry is wiped.
    #[test]
    fn stored_entries_hold_no_plaintext() {
        let secret: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(0x4d) ^ 0x91);
        let mut v = SecretVault::encrypted().unwrap();
        v.insert_symmetric(&secret, Export::Allowed).unwrap();
        v.insert_password(&secret).unwrap();
        for alg in [SigningAlgorithm::Ed25519, SigningAlgorithm::EcdsaP256Sha256] {
            v.insert_signing(alg, &secret, Export::Allowed).unwrap();
        }
        for i in 0..v.len() {
            let e = sealed(&mut v, i);
            assert_eq!(e.ct.len(), 32);
            let public = e.signing.as_ref().map_or(&[][..], |s| &s.public);
            for part in [&e.ct[..], &e.nonce, &e.tag, public] {
                assert!(
                    !part.windows(4).any(|w| secret.windows(4).any(|s| s == w)),
                    "slot {i}"
                );
            }
            // What `Drop` runs.
            e.wipe();
            assert!(e.ct.iter().all(|&b| b == 0));
        }
    }

    /// After insertion and use in encrypted mode, the stack holds no word of
    /// the master seed, of the entry keys nor of the secrets.
    #[cfg_attr(miri, ignore)]
    #[test]
    fn encrypted_mode_leaves_no_secret_on_the_stack() {
        let secret: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(0x4d) ^ 0x91);
        let mut v = SecretVault::encrypted().unwrap();
        let k = v.insert_symmetric(&secret, Export::Never).unwrap();
        let ed = SigningAlgorithm::Ed25519;
        let s = v.insert_signing(ed, &secret, Export::Never).unwrap();
        let m = v.master.as_ref().unwrap();
        let ctx = SecretVault::context(k, Export::Never);
        let ctx_s = SecretVault::context(s, Export::Never);
        let key = |info: &[u8]| m.entry_key(info).unwrap();
        let (key_k, key_s) = (key(&ctx.encode(None)), key(&ctx_s.encode(Some(ed))));
        let az = <crate::digest::Sha512 as crate::digest::Digest>::digest(&secret);
        // One probe per operation: a later one would hide what the previous
        // ones left.
        let seal = || {
            let e = m.seal(ctx, Secret::Bytes(SecretBytes::from_slice(&secret)));
            assert!(e.is_ok());
        };
        let open = || assert!(v.with_secret(k, <[u8]>::len).is_ok());
        let rebuild = || assert!(v.with_signing(s, |_| Ok(())).is_ok());
        let sign = || assert!(v.sign(s, b"message").is_ok());
        let operations: [(&str, &(dyn Fn() + Sync)); 4] = [
            ("seal", &seal),
            ("open", &open),
            ("rebuild", &rebuild),
            ("sign", &sign),
        ];
        for (name, f) in operations {
            let left = crate::sys::stack_probe::residue(f);
            let found = |b: &[u8]| {
                let w = b.as_chunks::<8>().0;
                w.iter()
                    .filter(|w| left.contains(&u64::from_le_bytes(**w)))
                    .count()
            };
            assert_eq!(
                [
                    m.0.with(found).unwrap(),
                    found(key_k.expose_secret()),
                    found(key_s.expose_secret()),
                    found(&secret),
                    found(&az)
                ],
                [0; 5],
                "{name}: words of the seed, entry keys, secret, SHA-512(secret)"
            );
        }
    }

    /// A vault can be moved to and shared with another thread.
    #[test]
    fn vault_is_send_and_sync() {
        fn check<T: Send + Sync>() {}
        check::<SecretVault>();
    }

    #[test]
    fn identifiers_are_checked() {
        MODES.into_iter().for_each(identifiers_are_checked_in);
    }

    /// [`identifiers_are_checked`] in one mode.
    fn identifiers_are_checked_in(new: Mode) {
        let mut v = new().unwrap();
        let mut w = new().unwrap();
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
        MODES.into_iter().for_each(kinds_are_separated_in);
    }

    /// [`kinds_are_separated`] in one mode.
    fn kinds_are_separated_in(new: Mode) {
        let mut v = new().unwrap();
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
        MODES.into_iter().for_each(aead_and_hkdf_in);
    }

    /// [`aead_and_hkdf`] in one mode.
    fn aead_and_hkdf_in(new: Mode) {
        let mut v = new().unwrap();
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
        MODES.into_iter().for_each(signatures_verify_in);
    }

    /// [`signatures_verify`] in one mode.
    fn signatures_verify_in(new: Mode) {
        let mut v = new().unwrap();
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
        let mut w = new().unwrap();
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
        MODES
            .into_iter()
            .for_each(insert_and_export_every_signing_algorithm_in);
    }

    /// [`insert_and_export_every_signing_algorithm`] in one mode.
    fn insert_and_export_every_signing_algorithm_in(new: Mode) {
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
        let mut v = new().unwrap();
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

    /// A forked child cannot use the seed, and dropping its copy of it leaves
    /// the parent's vault working. The child only does async-signal-safe work
    /// (`sys::isolated` tests), hence the call to the seed rather than to a
    /// whole operation, which would allocate.
    #[test]
    #[cfg(all(
        target_os = "linux",
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[cfg_attr(miri, ignore = "Miri does not emulate fork")]
    fn forked_child_is_refused_and_spares_the_parent() {
        use crate::sys::isolated::tests::area::in_child;
        let mut v = SecretVault::encrypted().unwrap();
        if !v.master.as_ref().is_some_and(|m| m.0.is_isolated()) {
            eprintln!("skipped: memfd_secret unavailable (kernel, seccomp or RLIMIT_MEMLOCK)");
            return;
        }
        let id = v.insert_symmetric(&[0x5A; 32], Export::Never).unwrap();
        let mut master = v.master.take();
        let code = in_child(|| {
            let refused = master
                .as_ref()
                .is_some_and(|m| matches!(m.0.with(|_| ()), Err(Error::Unsupported)));
            drop(master.take());
            i32::from(!refused)
        });
        assert_eq!(code, 0);
        v.master = master;
        assert_eq!(v.ct_eq(id, &[0x5A; 32]), Ok(true));
    }
}
