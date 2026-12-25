//! Encryption at rest and passwords (`docs/specs/opentls-api.md` §6.2,
//! `docs/specs/envelope.md`).
//!
//! - [`SealingKey`]: a 256-bit key sealing data into envelopes
//!   (AES-256-GCM-SIV, random nonce, key id). It leaves the process only
//!   protected by a password ([`SealingKey::to_protected`]).
//! - [`PasswordHash`]: Argon2id password hashes (random salt,
//!   constant-time verification).
//! - [`PasswordKdf`]: a sealing key derived from a password and a salt
//!   (Argon2id with the profile's parameters).
//! - [`Secret`]: opened plaintext, wiped on drop.
//!
//! The primitives are `crypto-core`'s (`AesGcmSiv`, `argon2`, HMAC-SHA-256,
//! random generator); this module only composes them as `envelope.md` §5
//! specifies. Keys live in `crypto-core` protected memory, wiped on release.
//!
//! Validation: this module's tests (vectors, round trips, wrong key /
//! password / AAD, tampering).

use crate::envelope::{
    Algorithm, Argon2Cost, Envelope, EnvelopeKind, HASH_LEN, KEY_ID_LEN, MAX_SEALED_PLAINTEXT,
    NONCE_LEN, SEALING_KEY_LEN, TAG_LEN, prefix_of,
};
use crate::error::{Error, ErrorKind, Result};
use crate::keys::check_export_password;
use crate::profile::SecurityProfile;
use crypto_core::aead::AesGcmSiv;
use crypto_core::digest::Sha256;
use crypto_core::kdf::{Argon2Params, Argon2Variant, argon2};
use crypto_core::mac::Hmac;
use crypto_core::secret::SecretBytes;

/// Text keyed by the sealing key to obtain its id (`envelope.md` §5).
const KEY_ID_LABEL: &[u8] = b"OpenTLS sealing key id v1";
/// Salt size written by this module.
pub(crate) const SALT_LEN: usize = 16;
/// Bounds of a caller salt for [`PasswordKdf::derive`].
const KDF_SALT: core::ops::RangeInclusive<usize> = 16..=1024;

/// Translates a `crypto-core` failure: a refused tag is a decryption
/// failure, a policy refusal stays one, the rest is a primitive failure.
pub(crate) fn crypto(e: crypto_core::Error) -> Error {
    let kind = match e {
        crypto_core::Error::VerificationFailed => ErrorKind::Decryption,
        crypto_core::Error::Prohibited { .. } => ErrorKind::Prohibited,
        _ => ErrorKind::Crypto,
    };
    Error::new(kind, e.to_string())
}

/// The error of a failed opening (wrong key, password or AAD, tampering):
/// one message for every cause.
pub(crate) fn decryption_failed() -> Error {
    Error::new(ErrorKind::Decryption, "decryption failed")
}

/// Random bytes.
pub(crate) fn random<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    crypto_core::rand::bytes(&mut out).map_err(crypto)?;
    Ok(out)
}

/// Argon2id of `password` and `salt` with `cost` (32 bytes, protected
/// memory).
pub(crate) fn argon2id(password: &[u8], salt: &[u8], cost: Argon2Cost) -> Result<SecretBytes> {
    let params = Argon2Params {
        iterations: cost.passes,
        memory_kib: cost.memory_kib,
        lanes: cost.lanes,
        // Lanes computed sequentially: no thread started by the library.
        threads: 1,
        ..Argon2Params::new(Argon2Variant::Argon2id, password, salt)
    };
    let mut out = SecretBytes::zeroed(HASH_LEN);
    argon2(&params, out.expose_secret_mut()).map_err(crypto)?;
    Ok(out)
}

/// Plaintext opened from an envelope, in protected memory wiped on drop.
/// Its `Debug` shows the length only.
pub struct Secret(pub(crate) SecretBytes);

impl Secret {
    /// The plaintext.
    #[must_use]
    pub fn expose_secret(&self) -> &[u8] {
        self.0.expose_secret()
    }

    /// Length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Empty plaintext?
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl core::fmt::Debug for Secret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Secret({} bytes)", self.0.len())
    }
}

/// A 256-bit key sealing data at rest (AES-256-GCM-SIV).
///
/// Every sealing draws a random nonce; the envelope carries the key id, so
/// a program holding several keys (rotation) knows which one opens it.
/// The key is never exported in plaintext: [`Self::to_protected`] encrypts
/// it under a password.
///
/// ```
/// use opentls::{ErrorKind, SealingKey};
///
/// let key = SealingKey::generate()?;
/// let envelope = key.seal(b"card number", b"customer 42")?;
/// let plaintext = key.open(&envelope, b"customer 42")?;
/// assert_eq!(plaintext.expose_secret(), b"card number");
/// // Other associated data: refused.
/// let err = key.open(&envelope, b"customer 43").unwrap_err();
/// assert_eq!(err.kind(), ErrorKind::Decryption);
/// # Ok::<(), opentls::Error>(())
/// ```
pub struct SealingKey {
    /// The key (protected memory).
    key: SecretBytes,
    /// Public identifier.
    id: [u8; KEY_ID_LEN],
}

impl core::fmt::Debug for SealingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SealingKey")
            .field("id", &self.id)
            .field("key", &"redacted")
            .finish()
    }
}

impl SealingKey {
    /// New random key.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Crypto`] if the random generator is unavailable.
    pub fn generate() -> Result<Self> {
        let mut key = SecretBytes::zeroed(SEALING_KEY_LEN);
        crypto_core::rand::priv_bytes(key.expose_secret_mut()).map_err(crypto)?;
        Ok(Self::from_secret(key))
    }

    /// Public 8-byte identifier of the key (`envelope.md` §5), also found
    /// in the envelopes it seals ([`Envelope::key_id`]).
    #[must_use]
    pub const fn id(&self) -> [u8; KEY_ID_LEN] {
        self.id
    }

    /// Seals `plaintext` (at most 1 GiB), bound to `aad` (associated data
    /// that must be given again to open, for example a record identifier).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] for a plaintext above 1 GiB;
    /// [`ErrorKind::Crypto`] if the random generator is unavailable.
    pub fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<Envelope> {
        self.seal_with_nonce(plaintext, aad, random()?)
    }

    /// Opens `envelope` sealed by this key with the same `aad`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Decryption`] for an envelope of another key, other
    /// associated data or any change; [`ErrorKind::InvalidInput`] for an
    /// envelope that is not sealed data.
    pub fn open(&self, envelope: &Envelope, aad: &[u8]) -> Result<Secret> {
        if envelope.kind() != EnvelopeKind::Sealed
            || envelope.algorithm() != Algorithm::Aes256GcmSiv
        {
            return Err(Error::invalid("not a sealed-data envelope"));
        }
        if envelope.key_id() != Some(self.id) {
            return Err(Error::new(
                ErrorKind::Decryption,
                "the envelope was sealed under another key",
            ));
        }
        let (Some(id), Some(nonce), Some(sealed)) =
            (envelope.field(0), envelope.field(1), envelope.field(2))
        else {
            return Err(Error::invalid("not a sealed-data envelope"));
        };
        let mut full_aad = prefix_of(EnvelopeKind::Sealed, Algorithm::Aes256GcmSiv, &[id, nonce]);
        full_aad.extend_from_slice(aad);
        open_aead(self.key.expose_secret(), nonce, &full_aad, sealed).map(Secret)
    }

    /// The key protected by `password`: an envelope of kind
    /// [`EnvelopeKind::ProtectedKey`] (Argon2id, 64 MiB, 3 passes, 4 lanes,
    /// random salt; AES-256-GCM-SIV). This is the only export of the key.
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
    /// The Argon2id cost is read from the envelope: an untrusted envelope
    /// may demand up to the `envelope.md` §2 maximum (1 GiB of memory and
    /// 16 passes) per call. Only use envelopes you stored yourself (or
    /// whose origin you trust) with this function.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Decryption`] for a wrong password or a changed
    /// envelope; [`ErrorKind::InvalidInput`] for an invalid envelope or one
    /// of another kind.
    pub fn from_protected(bytes: &[u8], password: &[u8]) -> Result<Self> {
        let env = Envelope::from_bytes(bytes)?;
        if env.kind() != EnvelopeKind::ProtectedKey {
            return Err(Error::invalid("not a protected-key envelope"));
        }
        let (Some(params), Some(salt), Some(id), Some(nonce), Some(wrapped)) = (
            env.field(0),
            env.field(1),
            env.field(2),
            env.field(3),
            env.field(4),
        ) else {
            return Err(Error::invalid("not a protected-key envelope"));
        };
        let wrapping = argon2id(password, salt, Argon2Cost::decode(params)?)?;
        let aad = prefix_of(
            EnvelopeKind::ProtectedKey,
            Algorithm::Argon2idAes256GcmSiv,
            &[params, salt, id, nonce],
        );
        let key = open_aead(wrapping.expose_secret(), nonce, &aad, wrapped)?;
        let key = Self::from_secret(key);
        if key.id.as_slice() != id {
            return Err(decryption_failed());
        }
        Ok(key)
    }

    /// Key of 32 secret bytes.
    fn from_secret(key: SecretBytes) -> Self {
        let mac = Hmac::<Sha256>::mac(key.expose_secret(), KEY_ID_LABEL);
        let mut id = [0u8; KEY_ID_LEN];
        for (d, s) in id.iter_mut().zip(mac.as_ref()) {
            *d = *s;
        }
        Self { key, id }
    }

    /// [`Self::seal`] with a given nonce (vectors).
    fn seal_with_nonce(
        &self,
        plaintext: &[u8],
        aad: &[u8],
        nonce: [u8; NONCE_LEN],
    ) -> Result<Envelope> {
        if plaintext.len() > MAX_SEALED_PLAINTEXT {
            return Err(Error::invalid("plaintext above 1 GiB"));
        }
        let mut full_aad = prefix_of(
            EnvelopeKind::Sealed,
            Algorithm::Aes256GcmSiv,
            &[&self.id, &nonce],
        );
        full_aad.extend_from_slice(aad);
        let sealed = seal_aead(self.key.expose_secret(), &nonce, &full_aad, plaintext)?;
        Envelope::new(
            EnvelopeKind::Sealed,
            Algorithm::Aes256GcmSiv,
            vec![self.id.to_vec(), nonce.to_vec(), sealed],
        )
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
        let aad = prefix_of(
            EnvelopeKind::ProtectedKey,
            Algorithm::Argon2idAes256GcmSiv,
            &[&params, &salt, &self.id, &nonce],
        );
        let wrapped = seal_aead(
            wrapping.expose_secret(),
            &nonce,
            &aad,
            self.key.expose_secret(),
        )?;
        let env = Envelope::new(
            EnvelopeKind::ProtectedKey,
            Algorithm::Argon2idAes256GcmSiv,
            vec![
                params.to_vec(),
                salt.to_vec(),
                self.id.to_vec(),
                nonce.to_vec(),
                wrapped,
            ],
        )?;
        Ok(env.to_bytes())
    }
}

/// AES-256-GCM-SIV sealing of `plaintext`: ciphertext then tag. The
/// plaintext is encrypted in protected memory, then copied out encrypted.
pub(crate) fn seal_aead(key: &[u8], nonce: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let nonce = <&[u8; NONCE_LEN]>::try_from(nonce).map_err(|_| decryption_failed())?;
    let aead = AesGcmSiv::new(key).map_err(crypto)?;
    let mut buf = SecretBytes::from_slice(plaintext);
    let tag = aead
        .seal_in_place(nonce, aad, buf.expose_secret_mut())
        .map_err(crypto)?;
    let mut out = Vec::with_capacity(plaintext.len() + TAG_LEN);
    out.extend_from_slice(buf.expose_secret());
    out.extend_from_slice(&tag);
    Ok(out)
}

/// AES-256-GCM-SIV opening of `sealed` (ciphertext then tag) into
/// protected memory.
pub(crate) fn open_aead(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    sealed: &[u8],
) -> Result<SecretBytes> {
    let nonce = <&[u8; NONCE_LEN]>::try_from(nonce).map_err(|_| decryption_failed())?;
    let (ciphertext, tag) = sealed
        .split_last_chunk::<TAG_LEN>()
        .ok_or_else(decryption_failed)?;
    let aead = AesGcmSiv::new(key).map_err(crypto)?;
    let mut buf = SecretBytes::from_slice(ciphertext);
    aead.open_in_place(nonce, aad, buf.expose_secret_mut(), tag)
        .map_err(|_| decryption_failed())?;
    Ok(buf)
}

/// An Argon2id password hash (envelope of kind
/// [`EnvelopeKind::PasswordHash`]): random 16-byte salt, 64 MiB, 3 passes,
/// 4 lanes; verification in constant time.
///
/// ```no_run
/// use opentls::PasswordHash;
///
/// let stored = PasswordHash::new(b"correct horse")?.to_bytes();
/// let hash = PasswordHash::from_bytes(&stored)?;
/// hash.verify(b"correct horse")?;
/// assert!(hash.verify(b"wrong").is_err());
/// # Ok::<(), opentls::Error>(())
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct PasswordHash {
    /// Envelope of kind `PasswordHash`.
    envelope: Envelope,
}

impl core::fmt::Debug for PasswordHash {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PasswordHash { .. }")
    }
}

impl PasswordHash {
    /// Hashes `password`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] for an empty password;
    /// [`ErrorKind::Crypto`] if the random generator is unavailable.
    pub fn new(password: &[u8]) -> Result<Self> {
        Self::with(password, Argon2Cost::STANDARD, random()?)
    }

    /// Checks `password` against the hash (constant-time comparison).
    ///
    /// The Argon2id cost is read from the envelope: an untrusted envelope
    /// may demand up to the `envelope.md` §2 maximum (1 GiB of memory and
    /// 16 passes) per call. Only use envelopes you stored yourself (or
    /// whose origin you trust) with this function.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Decryption`] for a wrong password.
    pub fn verify(&self, password: &[u8]) -> Result<()> {
        let (Some(params), Some(salt), Some(hash)) = (
            self.envelope.field(0),
            self.envelope.field(1),
            self.envelope.field(2),
        ) else {
            return Err(Error::invalid("not a password-hash envelope"));
        };
        let computed = argon2id(password, salt, Argon2Cost::decode(params)?)?;
        if computed.ct_eq(hash) {
            Ok(())
        } else {
            Err(Error::new(ErrorKind::Decryption, "wrong password"))
        }
    }

    /// Envelope encoding (to store).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.envelope.to_bytes()
    }

    /// Reads a stored hash. Parsing is cheap; [`Self::verify`] then costs
    /// what the envelope's Argon2id parameters demand (up to 1 GiB of
    /// memory and 16 passes): read only hashes you stored yourself.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] for an invalid envelope, one of another
    /// kind, or Argon2id parameters out of bounds (`envelope.md` §2).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let envelope = Envelope::from_bytes(bytes)?;
        if envelope.kind() != EnvelopeKind::PasswordHash {
            return Err(Error::invalid("not a password-hash envelope"));
        }
        Ok(Self { envelope })
    }

    /// Hash with given cost and salt.
    fn with(password: &[u8], cost: Argon2Cost, salt: [u8; SALT_LEN]) -> Result<Self> {
        if password.is_empty() {
            return Err(Error::invalid("empty password"));
        }
        let params = cost.check()?.encode();
        let hash = argon2id(password, &salt, cost)?;
        let envelope = Envelope::new(
            EnvelopeKind::PasswordHash,
            Algorithm::Argon2id,
            vec![
                params.to_vec(),
                salt.to_vec(),
                hash.expose_secret().to_vec(),
            ],
        )?;
        Ok(Self { envelope })
    }
}

/// Derives sealing keys from passwords (Argon2id with the parameters of a
/// [`SecurityProfile`]: 64 MiB, 3 passes, 4 lanes for `Standard` and
/// `PostQuantumHybrid`; 128 MiB, 4 passes, 4 lanes for `SovereignPqc`).
///
/// The same password, salt and profile always give the same key; the
/// caller keeps the salt (16 to 1024 bytes, random and unique per use) and
/// the profile.
///
/// ```no_run
/// use opentls::{PasswordKdf, SecurityProfile};
///
/// let salt = [7u8; 16]; // random in practice, stored with the data
/// let key = PasswordKdf::new(SecurityProfile::Standard).derive(b"passphrase", &salt)?;
/// let envelope = key.seal(b"notes", b"")?;
/// # Ok::<(), opentls::Error>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PasswordKdf {
    /// Profile giving the Argon2id parameters.
    profile: SecurityProfile,
}

impl PasswordKdf {
    /// Derivation with the parameters of `profile`.
    #[must_use]
    pub const fn new(profile: SecurityProfile) -> Self {
        Self { profile }
    }

    /// The sealing key of `password` and `salt`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] for an empty password or a salt outside
    /// 16 to 1024 bytes; [`ErrorKind::Crypto`] if the derivation fails.
    pub fn derive(&self, password: &[u8], salt: &[u8]) -> Result<SealingKey> {
        let cost = match self.profile {
            SecurityProfile::SovereignPqc => Argon2Cost::SOVEREIGN,
            _ => Argon2Cost::STANDARD,
        };
        derive_with(password, salt, cost)
    }
}

/// Key of `password` and `salt` with `cost`.
fn derive_with(password: &[u8], salt: &[u8], cost: Argon2Cost) -> Result<SealingKey> {
    if password.is_empty() {
        return Err(Error::invalid("empty password"));
    }
    if !KDF_SALT.contains(&salt.len()) {
        return Err(Error::invalid("the salt must be 16 to 1024 bytes"));
    }
    Ok(SealingKey::from_secret(argon2id(
        password,
        salt,
        cost.check()?,
    )?))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Cheapest parameters the envelope accepts (19 MiB, 2 passes, 1 lane).
    const MIN: Argon2Cost = Argon2Cost {
        memory_kib: 19_456,
        passes: 2,
        lanes: 1,
    };

    fn unhex(h: &str) -> Vec<u8> {
        (0..h.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
            .collect()
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn fixed_key() -> SealingKey {
        SealingKey::from_secret(SecretBytes::from_slice(&[0x42; 32]))
    }

    /// Known answer: fixed key, nonce, plaintext and AAD.
    #[test]
    fn sealed_vector() {
        let key = fixed_key();
        let env = key.seal_with_nonce(b"OpenTLS", b"aad", [0x24; 12]).unwrap();
        let bytes = env.to_bytes();
        assert_eq!(hex(&bytes[..36]), SEALED_PREFIX);
        assert_eq!(hex(&bytes), SEALED_VECTOR);
        let back = Envelope::from_bytes(&unhex(SEALED_VECTOR)).unwrap();
        assert_eq!(key.open(&back, b"aad").unwrap().expose_secret(), b"OpenTLS");
    }

    /// Header, key id field and nonce field of [`SEALED_VECTOR`].
    const SEALED_PREFIX: &str =
        "4f544c530101000100000008e1d11d47b68e55250000000c242424242424242424242424";
    /// Sealed envelope of "OpenTLS" (key 0x42 × 32, nonce 0x24 × 12, AAD
    /// "aad"); cross-checked with an independent AES-GCM-SIV and HMAC
    /// implementation (Python `cryptography`), and recomputed from
    /// `envelope.md` by the pure-Python reference (`tools/mathref/envelope.py`,
    /// step 4 of `scripts/verify-mathref.sh`, `docs/specs/mathref.md`).
    const SEALED_VECTOR: &str = concat!(
        "4f544c530101000100000008e1d11d47b68e55250000000c242424242424242424242424",
        "00000017f6fb0a4510e76ad47b2a4cfd454aea2d03f21e7586502f"
    );

    #[test]
    fn seal_open_and_refusals() {
        let key = SealingKey::generate().unwrap();
        let env = key.seal(b"data", b"ctx").unwrap();
        assert_eq!(env.key_id(), Some(key.id()));
        assert_eq!(key.open(&env, b"ctx").unwrap().expose_secret(), b"data");
        let empty = key.seal(b"", b"").unwrap();
        assert!(key.open(&empty, b"").unwrap().is_empty());
        // Wrong AAD, wrong key.
        assert_eq!(
            key.open(&env, b"ctx2").unwrap_err().kind(),
            ErrorKind::Decryption
        );
        let other = SealingKey::generate().unwrap();
        assert_eq!(
            other.open(&env, b"ctx").unwrap_err().kind(),
            ErrorKind::Decryption
        );
        // Every byte of the envelope is authenticated (header and fields).
        let bytes = env.to_bytes();
        for i in 0..bytes.len() {
            let mut b = bytes.clone();
            b[i] ^= 0x01;
            if let Ok(e) = Envelope::from_bytes(&b) {
                assert!(key.open(&e, b"ctx").is_err(), "byte {i}");
            }
        }
        // Random nonces: two sealings differ.
        assert_ne!(key.seal(b"data", b"ctx").unwrap(), env);
        // Not sealed data.
        let hash = PasswordHash::with(b"pw", MIN, [1; 16]).unwrap();
        let e = Envelope::from_bytes(&hash.to_bytes()).unwrap();
        assert_eq!(
            key.open(&e, b"").unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        assert!(format!("{key:?}").contains("redacted"));
        assert_eq!(
            format!("{:?}", key.open(&env, b"ctx").unwrap()),
            "Secret(4 bytes)"
        );
    }

    #[test]
    fn protected_key_round_trip_and_refusals() {
        let key = SealingKey::generate().unwrap();
        let bytes = key.protect_with(b"pw", MIN, [3; 16], [4; 12]).unwrap();
        let back = SealingKey::from_protected(&bytes, b"pw").unwrap();
        assert_eq!(back.id(), key.id());
        let env = key.seal(b"x", b"").unwrap();
        assert_eq!(back.open(&env, b"").unwrap().expose_secret(), b"x");
        assert_eq!(
            SealingKey::from_protected(&bytes, b"pX")
                .unwrap_err()
                .kind(),
            ErrorKind::Decryption
        );
        // Changed key id (authenticated).
        let mut b = bytes.clone();
        let id_at = 8 + 4 + 12 + 4 + 16 + 4;
        b[id_at] ^= 1;
        assert_eq!(
            SealingKey::from_protected(&b, b"pw").unwrap_err().kind(),
            ErrorKind::Decryption
        );
        assert_eq!(
            key.protect_with(b"", MIN, [3; 16], [4; 12])
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            SealingKey::from_protected(&env.to_bytes(), b"pw")
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
    }

    /// Known answer: password hash of "password" with salt 0x01 × 16 and
    /// the minimum parameters.
    #[test]
    fn password_hash_vector_and_refusals() {
        let h = PasswordHash::with(b"password", MIN, [1; 16]).unwrap();
        assert_eq!(hex(&h.to_bytes()), PASSWORD_HASH_VECTOR);
        let back = PasswordHash::from_bytes(&unhex(PASSWORD_HASH_VECTOR)).unwrap();
        back.verify(b"password").unwrap();
        assert_eq!(
            back.verify(b"passwore").unwrap_err().kind(),
            ErrorKind::Decryption
        );
        assert!(PasswordHash::with(b"", MIN, [1; 16]).is_err());
        assert_eq!(format!("{back:?}"), "PasswordHash { .. }");
        let sealed = fixed_key().seal(b"", b"").unwrap();
        assert!(PasswordHash::from_bytes(&sealed.to_bytes()).is_err());
    }

    /// Password hash of "password" (salt 0x01 × 16, 19 MiB, 2 passes,
    /// 1 lane). Independently confirmed: recomputed from `envelope.md` and
    /// RFC 9106 by the pure-Python reference Argon2id
    /// (`tools/mathref/argon2.py`, `envelope.py`; `scripts/verify-mathref.sh`).
    const PASSWORD_HASH_VECTOR: &str = concat!(
        "4f544c53010302010000000c00004c000000000200000001",
        "0000001001010101010101010101010101010101",
        "0000002014695787c8ad1a210f90997854ba075c517b97924ed513e244aa058c48a03ea3"
    );

    #[test]
    fn kdf_is_deterministic_and_checks_its_inputs() {
        let a = derive_with(b"pw", &[9; 16], MIN).unwrap();
        let b = derive_with(b"pw", &[9; 16], MIN).unwrap();
        assert_eq!(a.id(), b.id());
        let c = derive_with(b"pw", &[8; 16], MIN).unwrap();
        assert_ne!(a.id(), c.id());
        for salt in [&[0u8; 15][..], &[0u8; 1025][..]] {
            assert_eq!(
                derive_with(b"pw", salt, MIN).unwrap_err().kind(),
                ErrorKind::InvalidInput
            );
        }
        assert!(derive_with(b"", &[9; 16], MIN).is_err());
        assert_eq!(
            PasswordKdf::default(),
            PasswordKdf::new(SecurityProfile::Standard)
        );
    }

    /// Known answer: the fixed key protected by "password" (salt 0x03 × 16,
    /// nonce 0x04 × 12, minimum parameters).
    #[test]
    fn protected_key_vector() {
        let key = fixed_key();
        let bytes = key
            .protect_with(b"password", MIN, [3; 16], [4; 12])
            .unwrap();
        assert_eq!(hex(&bytes), PROTECTED_KEY_VECTOR);
        let back = SealingKey::from_protected(&unhex(PROTECTED_KEY_VECTOR), b"password").unwrap();
        assert_eq!(back.id(), key.id());
    }

    /// Protected-key envelope of the key 0x42 × 32 ("password", salt
    /// 0x03 × 16, nonce 0x04 × 12, 19 MiB, 2 passes, 1 lane). Independently
    /// confirmed by the pure-Python reference (Argon2id, AES-256-GCM-SIV,
    /// HMAC-SHA-256; `tools/mathref/envelope.py`, `scripts/verify-mathref.sh`).
    const PROTECTED_KEY_VECTOR: &str = concat!(
        "4f544c53010403010000000c00004c000000000200000001",
        "0000001003030303030303030303030303030303",
        "00000008e1d11d47b68e5525",
        "0000000c040404040404040404040404",
        "00000030d72083f972e4a53262858c495e4d0684d3d0b3392f2df7e3083cece27d85a67f",
        "7a5fe4cde62ecd92a496fa738494f2d2"
    );

    /// Known answer: id of the key derived from "password" and the salt
    /// 0x09 × 16 with the minimum parameters.
    #[test]
    fn kdf_vector() {
        let key = derive_with(b"password", &[9; 16], MIN).unwrap();
        assert_eq!(hex(&key.id()), KDF_KEY_ID_MIN);
    }

    /// Key ids of `PasswordKdf` keys ("password", salt 0x09 × 16): minimum
    /// parameters, `Standard` (64 MiB, 3 passes, 4 lanes) and `SovereignPqc`
    /// (128 MiB, 4 passes, 4 lanes). The id (HMAC-SHA-256 of the key) pins
    /// the derived key. Independently confirmed by the pure-Python reference
    /// Argon2id (`tools/mathref/envelope.py`; the two profile values with
    /// `scripts/verify-mathref.sh --slow`).
    const KDF_KEY_ID_MIN: &str = "3318050892f89de2";
    const KDF_KEY_ID_STANDARD: &str = "4e19d44588e7bc89";
    const KDF_KEY_ID_SOVEREIGN: &str = "5c772538a30d2d24";

    /// The default parameters (64 MiB, 3 passes, 4 lanes) work end to end
    /// and give the known `Standard` key.
    #[test]
    fn default_parameters() {
        let h = PasswordHash::new(b"pw").unwrap();
        h.verify(b"pw").unwrap();
        let k = PasswordKdf::default()
            .derive(b"password", &[9; 16])
            .unwrap();
        assert_eq!(hex(&k.id()), KDF_KEY_ID_STANDARD);
        let p = k.to_protected(b"pw2").unwrap();
        assert_eq!(SealingKey::from_protected(&p, b"pw2").unwrap().id(), k.id());
    }

    /// The `SovereignPqc` parameters (128 MiB, 4 passes, 4 lanes) give the
    /// known key (separate test: runs in parallel with the others).
    #[test]
    fn sovereign_kdf_vector() {
        let s = PasswordKdf::new(SecurityProfile::SovereignPqc)
            .derive(b"password", &[9; 16])
            .unwrap();
        assert_eq!(hex(&s.id()), KDF_KEY_ID_SOVEREIGN);
    }
}
