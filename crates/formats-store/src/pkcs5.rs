//! PKCS#5 v2.1 (RFC 8018): PBES2 password-based encryption, and
//! `EncryptedPrivateKeyInfo` (RFC 5958 §3) which uses it for private
//! keys (`ENCRYPTED PRIVATE KEY`).
//!
//! ## Supported
//!
//! - KDF: PBKDF2 (RFC 8018 §5.2) with HMAC-SHA256, HMAC-SHA384 or
//!   HMAC-SHA512 (base, `docs/specs/socle-actif.md` §4).
//! - Encryption: AES-128/192/256-CBC with PKCS#7 padding, the only
//!   schemes OpenSSL writes into a PKCS#8 (it refuses AEADs:
//!   "AEAD ciphers not supported"); **bounded CBC exception**
//!   (`docs/specs/decisions.md` §1.12, `cbc` module). PKCS#8 has no
//!   MAC: this is a limitation of the standard.
//!
//! ## Refused
//!
//! - **Proscribed** (§1.9), with `Error::Crypto(Prohibited)`: PBES1
//!   (PBKDF1 with MD2/MD5/SHA-1, DES or RC2), PKCS#12 PBEs (3DES, RC2,
//!   RC4), and DES, 3DES or RC2 under PBES2. Accepted consequence: keys
//!   encrypted by old tools with these schemes are not readable.
//! - **SHA-1** (§1.11): PBKDF2-HMAC-SHA1, including via the standard's
//!   default value (absent PRF), is refused (`Prohibited`).
//! - **Removed** (§1.12), also `Prohibited`: scrypt, HMAC-SHA224 PRF,
//!   HMAC-SHA512/224 and HMAC-SHA512/256, Camellia, ARIA, SEED and SM4 in
//!   CBC.
//! - Other schemes (GCM…): `UnsupportedParameters`.
//!
//! ## Guarantees
//!
//! - **A single decryption error** ([`Error::DecryptionFailed`]):
//!   wrong password, invalid padding and invalid inner structure are
//!   indistinguishable by the message, and the padding is checked in constant
//!   time (`pkcs7_unpad_len` from `crypto-core`): no padding
//!   oracle. The duration differs only between success and failure, which are
//!   observable anyway. PBES2 does not authenticate: a wrong
//!   password gives a valid padding about once in 256; it is
//!   then the reading of the inner PKCS#8 that fails, with the same error
//!   ([`crate::key::PrivateKey::from_encrypted_der`]).
//! - **Secrets**: the derived key and the plaintext stay in protected memory
//!   ([`SecretBytes`]); encryption works in place in a protected
//!   buffer; the password is borrowed, never copied.
//! - **Bounded denial of service** ([`DecryptLimits`]): a hostile file
//!   cannot impose billions of PBKDF2 iterations. The bound
//!   (10 million iterations) is a deliberate deviation (OpenSSL has
//!   none), adjustable by the caller.
//! - **Default writing parameters** (decision of 2026-11-25,
//!   decisions.md §1.10): [`Pbes2Params::default`] =
//!   [`Pbes2Params::recommended`], PBKDF2-HMAC-SHA256 with
//!   [`DEFAULT_PBKDF2_ITERATIONS`] (600,000, OWASP 2023 recommendation),
//!   AES-256-CBC, 16-byte salt: each password guess costs an attacker
//!   about 300 times more than with OpenSSL's 2048 iterations,
//!   for a few tens of milliseconds when opening; the
//!   file remains readable by OpenSSL. [`Pbes2Params::openssl_default`]
//!   reproduces OpenSSL (2048 iterations) when identical parameters
//!   are requested.
//!
//! Validation: module tests; `tests/pkcs5_oracles.rs` (files
//! from `openssl pkcs8 -topk8` read back for each PRF and AES cipher;
//! files produced here decrypted by OpenSSL; structure identical to
//! OpenSSL's; refusal of proscribed schemes); constant-time audit
//! of the padding: `examples/formats_ct_audit` (`pkcs5` section).

use core::fmt;

use crypto_core::digest::DigestAlgorithm;
use crypto_core::kdf::pbkdf2_hmac;
use crypto_core::secret::SecretBytes;

use crate::Error;
use crate::cbc;
use crate::der::{self, Constructed, Encode, OctetString, Reader, SmallUint, Tag, Writer};
use crate::oid::{self, ObjectIdentifier, Oid};
use crate::spki::{AlgId, AlgParams, AlgorithmIdentifier};

/// PBKDF2 pseudo-random function (base: SHA-2 only).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Prf {
    /// HMAC-SHA256.
    HmacSha256,
    /// HMAC-SHA384.
    HmacSha384,
    /// HMAC-SHA512.
    HmacSha512,
}

/// PRF ↔ OID ↔ digest mapping.
const PRFS: [(Prf, Oid, DigestAlgorithm); 3] = [
    (
        Prf::HmacSha256,
        oid::HMAC_WITH_SHA256,
        DigestAlgorithm::Sha256,
    ),
    (
        Prf::HmacSha384,
        oid::HMAC_WITH_SHA384,
        DigestAlgorithm::Sha384,
    ),
    (
        Prf::HmacSha512,
        oid::HMAC_WITH_SHA512,
        DigestAlgorithm::Sha512,
    ),
];

impl Prf {
    /// OID and digest.
    pub(crate) fn entry(self) -> (Oid, DigestAlgorithm) {
        PRFS.iter()
            .find(|(p, _, _)| *p == self)
            .map_or((oid::HMAC_WITH_SHA256, DigestAlgorithm::Sha256), |e| {
                (e.1, e.2)
            })
    }
}

/// Derivation function (PBKDF2 only: scrypt is removed, §1.12).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kdf {
    /// PBKDF2.
    Pbkdf2 {
        /// Pseudo-random function.
        prf: Prf,
        /// Iteration count (≥ 1).
        iterations: u64,
    },
}

/// PBES2 symmetric cipher (AES-CBC, bounded exception §1.12).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Cipher {
    /// AES-128-CBC.
    Aes128Cbc,
    /// AES-192-CBC.
    Aes192Cbc,
    /// AES-256-CBC.
    Aes256Cbc,
}

/// Cipher ↔ OID ↔ key size mapping.
const CIPHERS: [(Cipher, Oid, usize); 3] = [
    (Cipher::Aes128Cbc, oid::AES_128_CBC, 16),
    (Cipher::Aes192Cbc, oid::AES_192_CBC, 24),
    (Cipher::Aes256Cbc, oid::AES_256_CBC, 32),
];

impl Cipher {
    /// OID and key size.
    fn entry(self) -> (Oid, usize) {
        CIPHERS
            .iter()
            .find(|(c, _, _)| *c == self)
            .map_or((oid::AES_256_CBC, 32), |e| (e.1, e.2))
    }
}

/// PBES2 encryption parameters when writing.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Pbes2Params {
    /// Key derivation.
    pub kdf: Kdf,
    /// Cipher.
    pub cipher: Cipher,
    /// Size of the random salt, in bytes (≥ 8, SP 800-132 §5.1).
    pub salt_len: usize,
}

impl Pbes2Params {
    /// OpenSSL 3/4 defaults (`pkcs8 -topk8`, `genpkey -aes…`):
    /// PBKDF2-HMAC-SHA256, 2048 iterations, AES-256-CBC, 16-byte salt.
    #[must_use]
    pub const fn openssl_default() -> Self {
        Self {
            kdf: Kdf::Pbkdf2 {
                prf: Prf::HmacSha256,
                iterations: 2048,
            },
            cipher: Cipher::Aes256Cbc,
            salt_len: 16,
        }
    }

    /// OpenTLS default, always readable by OpenSSL: PBKDF2-HMAC-SHA256
    /// with [`DEFAULT_PBKDF2_ITERATIONS`] iterations, AES-256-CBC, 16-byte
    /// salt.
    #[must_use]
    pub const fn recommended() -> Self {
        Self {
            kdf: Kdf::Pbkdf2 {
                prf: Prf::HmacSha256,
                iterations: DEFAULT_PBKDF2_ITERATIONS,
            },
            cipher: Cipher::Aes256Cbc,
            salt_len: 16,
        }
    }
}

impl Default for Pbes2Params {
    /// [`Pbes2Params::recommended`] (600,000 iterations, decisions.md §1.10).
    fn default() -> Self {
        Self::recommended()
    }
}

/// Default PBKDF2 iteration count when writing (decisions.md §1.10;
/// OpenSSL: 2048).
pub const DEFAULT_PBKDF2_ITERATIONS: u64 = 600_000;

/// Smallest PBKDF2 salt accepted, when reading as when writing
/// (RFC 8018 §4.1: "at least eight octets"). OpenSSL writes 16 bytes
/// by default (PBES2 and PBMAC1). The iteration count has no floor
/// beyond 1 when reading: `openssl pkcs12 -iter 1` and `pkcs8 -iter 1`
/// produce such files deliberately.
pub const MIN_SALT_LEN: usize = 8;

/// Bounds applied to the parameters read from an encrypted file.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DecryptLimits {
    /// Maximum number of PBKDF2 iterations of one derivation.
    pub max_pbkdf2_iterations: u64,
    /// Maximum number of PBKDF2 iterations summed over all the
    /// derivations of one file (PKCS#12: MAC and every encrypted bag),
    /// so that a container with many encrypted bags cannot multiply
    /// the per-derivation bound.
    pub max_total_pbkdf2_iterations: u64,
}

impl Default for DecryptLimits {
    /// 10 million PBKDF2 iterations per derivation, 30 million per file.
    fn default() -> Self {
        Self {
            max_pbkdf2_iterations: 10_000_000,
            max_total_pbkdf2_iterations: 30_000_000,
        }
    }
}

impl DecryptLimits {
    /// Charges `iterations` to the remaining budget of a file
    /// (`remaining`, initialised from
    /// [`DecryptLimits::max_total_pbkdf2_iterations`]).
    ///
    /// # Errors
    ///
    /// [`Error::KdfLimit`] if the derivation exceeds the per-derivation
    /// bound or the remaining budget.
    pub fn charge(&self, remaining: &mut u64, iterations: u64) -> Result<(), Error> {
        if iterations == 0 || iterations > self.max_pbkdf2_iterations || iterations > *remaining {
            return Err(Error::KdfLimit);
        }
        *remaining -= iterations;
        Ok(())
    }
}

/// Recognised proscribed (§1.9) or removed (§1.11, §1.12) schemes, with
/// the name passed to `crypto_core::policy::check_name` to produce
/// the `Prohibited` error.
const PROHIBITED: [(Oid, &str); 28] = [
    // PBES1 (RFC 8018 A.3): PBKDF1 + MD2/MD5/SHA-1 + DES/RC2.
    (Oid::from_dotted("1.2.840.113549.1.5.1"), "PBKDF1"),
    (Oid::from_dotted("1.2.840.113549.1.5.3"), "PBKDF1"),
    (Oid::from_dotted("1.2.840.113549.1.5.4"), "PBKDF1"),
    (Oid::from_dotted("1.2.840.113549.1.5.6"), "PBKDF1"),
    (Oid::from_dotted("1.2.840.113549.1.5.10"), "PBKDF1"),
    (Oid::from_dotted("1.2.840.113549.1.5.11"), "PBKDF1"),
    // PKCS#12 PBEs (RFC 7292 appendix C).
    (Oid::from_dotted("1.2.840.113549.1.12.1.1"), "RC4"),
    (Oid::from_dotted("1.2.840.113549.1.12.1.2"), "RC4"),
    (Oid::from_dotted("1.2.840.113549.1.12.1.3"), "DES-EDE3-CBC"),
    (Oid::from_dotted("1.2.840.113549.1.12.1.4"), "DES-EDE-CBC"),
    (Oid::from_dotted("1.2.840.113549.1.12.1.5"), "RC2-CBC"),
    (Oid::from_dotted("1.2.840.113549.1.12.1.6"), "RC2-40-CBC"),
    // Ciphers under PBES2.
    (Oid::from_dotted("1.3.14.3.2.7"), "DES-CBC"),
    (Oid::from_dotted("1.2.840.113549.3.7"), "DES-EDE3-CBC"),
    (Oid::from_dotted("1.2.840.113549.3.2"), "RC2-CBC"),
    // PRFs over SHA-1 (§1.11) or removed digests (§1.12).
    (oid::HMAC_WITH_SHA1, "HMAC-SHA1"),
    (oid::HMAC_WITH_SHA224, "SHA2-224"),
    (oid::HMAC_WITH_SHA512_224, "SHA2-512/224"),
    (oid::HMAC_WITH_SHA512_256, "SHA2-512/256"),
    // Removed KDFs and ciphers (§1.12).
    (oid::SCRYPT, "SCRYPT"),
    (oid::CAMELLIA_128_CBC, "CAMELLIA-128-CBC"),
    (oid::CAMELLIA_192_CBC, "CAMELLIA-192-CBC"),
    (oid::CAMELLIA_256_CBC, "CAMELLIA-256-CBC"),
    (oid::ARIA_128_CBC, "ARIA-128-CBC"),
    (oid::ARIA_192_CBC, "ARIA-192-CBC"),
    (oid::ARIA_256_CBC, "ARIA-256-CBC"),
    (oid::SM4_CBC, "SM4-CBC"),
    (Oid::from_dotted("1.2.410.200004.1.4"), "SEED-CBC"),
];

/// `Prohibited` error if `oid` designates a proscribed scheme.
fn check_prohibited(oid: ObjectIdentifier<'_>) -> Result<(), Error> {
    if let Some((_, name)) = PROHIBITED.iter().find(|(o, _)| oid == *o) {
        crypto_core::policy::check_name(name)?;
        // Name absent from the policy: refused anyway.
        return Err(Error::UnsupportedParameters);
    }
    Ok(())
}

/// PBES2 parameters read from a file (public salt and IV).
#[derive(Clone, Copy)]
pub struct Pbes2<'a> {
    /// Derivation.
    pub kdf: Kdf,
    /// Salt.
    pub salt: &'a [u8],
    /// Cipher.
    pub cipher: Cipher,
    /// Initialisation vector (16 bytes).
    pub iv: &'a [u8; 16],
}

impl fmt::Debug for Pbes2<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Pbes2({:?}, {:?})", self.kdf, self.cipher)
    }
}

impl<'a> Pbes2<'a> {
    /// Interprets a password-based encryption `AlgorithmIdentifier`.
    ///
    /// # Errors
    ///
    /// `Prohibited` for a proscribed scheme; [`Error::UnsupportedParameters`]
    /// for an unsupported scheme or inconsistent parameters
    /// (`keyLength` different from the AES key size); invalid DER.
    pub fn from_algorithm(alg: &AlgorithmIdentifier<'a>) -> Result<Self, Error> {
        check_prohibited(alg.oid)?;
        if alg.oid != oid::PBES2 {
            return Err(Error::UnsupportedParameters);
        }
        let t = alg.params.ok_or(Error::UnsupportedParameters)?;
        let mut r = Reader::new(t.raw);
        let mut s = r.sequence()?;
        let kdf_alg = AlgorithmIdentifier::read(&mut s)?;
        let enc_alg = AlgorithmIdentifier::read(&mut s)?;
        s.finish()?;
        r.finish()?;

        check_prohibited(enc_alg.oid)?;
        let (cipher, key_len) = CIPHERS
            .iter()
            .find(|(_, o, _)| enc_alg.oid == *o)
            .map(|(c, _, l)| (*c, *l))
            .ok_or(Error::UnsupportedParameters)?;
        let iv_t = enc_alg.params.ok_or(Error::UnsupportedParameters)?;
        if iv_t.tag != Tag::OCTET_STRING {
            return Err(Error::UnsupportedParameters);
        }
        let iv = <&[u8; 16]>::try_from(iv_t.value).map_err(|_| Error::UnsupportedParameters)?;

        let kp = kdf_alg.params.ok_or(Error::UnsupportedParameters)?;
        let mut r = Reader::new(kp.raw);
        let mut s = r.sequence()?;
        let (kdf, salt) = if kdf_alg.oid == oid::PBKDF2 {
            // Only the `specified` form of the salt exists in practice.
            let salt = s.octet_string()?;
            if salt.len() < MIN_SALT_LEN {
                return Err(Error::KdfLimit);
            }
            let iterations = s.u64()?;
            if s.peek_tag() == Some(Tag::INTEGER) && s.u64()? != key_len as u64 {
                return Err(Error::UnsupportedParameters);
            }
            let prf = if s.is_empty() {
                // Absent PRF = HMAC-SHA1 (the standard's default value).
                crypto_core::policy::check_name("HMAC-SHA1")?;
                return Err(Error::UnsupportedParameters);
            } else {
                let p = AlgorithmIdentifier::read(&mut s)?;
                check_prohibited(p.oid)?;
                if !p.params_absent_or_null() {
                    return Err(Error::UnsupportedParameters);
                }
                PRFS.iter()
                    .find(|(_, o, _)| p.oid == *o)
                    .map(|(prf, _, _)| *prf)
                    .ok_or(Error::UnsupportedParameters)?
            };
            (Kdf::Pbkdf2 { prf, iterations }, salt)
        } else {
            check_prohibited(kdf_alg.oid)?;
            return Err(Error::UnsupportedParameters);
        };
        s.finish()?;
        r.finish()?;
        Ok(Self {
            kdf,
            salt,
            cipher,
            iv,
        })
    }
}

/// Derives the AES key into a protected buffer, after checking the bounds.
fn derive_key(
    kdf: &Kdf,
    password: &[u8],
    salt: &[u8],
    key_len: usize,
    limits: &DecryptLimits,
) -> Result<SecretBytes, Error> {
    let mut key = SecretBytes::zeroed(key_len);
    match *kdf {
        Kdf::Pbkdf2 { prf, iterations } => {
            if iterations == 0 || iterations > limits.max_pbkdf2_iterations {
                return Err(Error::KdfLimit);
            }
            let (_, md) = prf.entry();
            pbkdf2_hmac(md, password, salt, iterations, key.expose_secret_mut())?;
        }
    }
    Ok(key)
}

/// Decrypts a PBES2 content; returns the unpadded plaintext, in
/// protected memory.
///
/// # Errors
///
/// [`Error::KdfLimit`] if the derivation parameters exceed
/// `limits`; [`Error::DecryptionFailed`] for any decryption
/// failure (password, length, padding).
pub fn decrypt(
    params: &Pbes2<'_>,
    password: &[u8],
    ciphertext: &[u8],
    limits: &DecryptLimits,
) -> Result<SecretBytes, Error> {
    // Length checked before derivation: a malformed input must not
    // cost up to `max_pbkdf2_iterations` (the length is public,
    // the check reveals nothing about the password).
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return Err(Error::DecryptionFailed);
    }
    let (_, key_len) = params.cipher.entry();
    let key = derive_key(&params.kdf, password, params.salt, key_len, limits)?;
    cbc::decrypt_padded(key.expose_secret(), params.iv, ciphertext)
}

/// Encoder of the PBES2 `AlgorithmIdentifier`.
struct Pbes2Der<'a> {
    /// Parameters.
    params: &'a Pbes2Params,
    /// Salt.
    salt: &'a [u8],
    /// IV.
    iv: &'a [u8; 16],
}

impl Pbes2Der<'_> {
    /// Builds the encoding tree and applies `f` to it.
    fn with<R>(&self, f: impl FnOnce(&dyn Encode) -> R) -> R {
        let (cipher_oid, _) = self.params.cipher.entry();
        let salt = OctetString(self.salt);
        let iv = OctetString(self.iv);
        let enc = AlgId {
            oid: cipher_oid,
            params: AlgParams::Der(&iv),
        };
        match self.params.kdf {
            Kdf::Pbkdf2 { prf, iterations } => {
                let it = SmallUint(iterations);
                let (prf_oid, _) = prf.entry();
                let prf_alg = AlgId {
                    oid: prf_oid,
                    params: AlgParams::Null,
                };
                // The PRF is always explicit (never the default value
                // HMAC-SHA1, which is refused).
                let kdf_params = Constructed {
                    tag: Tag::SEQUENCE,
                    items: &[&salt, &it, &prf_alg],
                };
                let kdf = AlgId {
                    oid: oid::PBKDF2,
                    params: AlgParams::Der(&kdf_params),
                };
                outer(&kdf, &enc, f)
            }
        }
    }
}

/// `AlgorithmIdentifier { PBES2, { kdf, enc } }`, passed to `f`.
fn outer<R>(kdf: &AlgId<'_>, enc: &AlgId<'_>, f: impl FnOnce(&dyn Encode) -> R) -> R {
    let params = Constructed {
        tag: Tag::SEQUENCE,
        items: &[kdf, enc],
    };
    f(&AlgId {
        oid: oid::PBES2,
        params: AlgParams::Der(&params),
    })
}

impl Encode for Pbes2Der<'_> {
    fn encoded_len(&self) -> Result<usize, Error> {
        self.with(|e| e.encoded_len())
    }
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        self.with(|e| e.encode(w))
    }
}

/// Encrypts `plaintext` (PBES2) and returns the encoded `AlgorithmIdentifier`
/// and the ciphertext. Salt and IV are drawn from the `crypto-core` generator; the
/// padding and encryption are done in place in a protected buffer.
///
/// # Errors
///
/// Invalid parameters ([`Error::KdfLimit`]: zero iterations, salt
/// < 8 bytes); random generator
/// error.
pub fn encrypt(
    params: &Pbes2Params,
    password: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), Error> {
    if params.salt_len < MIN_SALT_LEN || params.salt_len > 1024 {
        return Err(Error::KdfLimit);
    }
    let mut salt = vec![0u8; params.salt_len];
    crypto_core::rand::bytes(&mut salt)?;
    let mut iv = [0u8; 16];
    crypto_core::rand::bytes(&mut iv)?;
    let (_, key_len) = params.cipher.entry();
    // When writing, only the primitive's bounds apply.
    let limits = DecryptLimits {
        max_pbkdf2_iterations: u64::MAX,
        max_total_pbkdf2_iterations: u64::MAX,
    };
    let key = derive_key(&params.kdf, password, &salt, key_len, &limits)?;
    let buf = cbc::encrypt_padded(key.expose_secret(), &iv, plaintext)?;
    let alg = der::to_vec(&Pbes2Der {
        params,
        salt: &salt,
        iv: &iv,
    })?;
    Ok((alg, buf.expose_secret().to_vec()))
}

/// `EncryptedPrivateKeyInfo` read.
#[derive(Clone, Copy)]
pub struct EncryptedPrivateKeyInfo<'a> {
    /// Encryption scheme.
    pub algorithm: AlgorithmIdentifier<'a>,
    /// Encrypted data.
    pub encrypted_data: &'a [u8],
}

impl fmt::Debug for EncryptedPrivateKeyInfo<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "EncryptedPrivateKeyInfo({:?}, {} bytes)",
            self.algorithm,
            self.encrypted_data.len()
        )
    }
}

impl<'a> EncryptedPrivateKeyInfo<'a> {
    /// Parses a DER containing exactly one `EncryptedPrivateKeyInfo`.
    ///
    /// # Errors
    ///
    /// Invalid DER.
    pub fn parse(der: &'a [u8]) -> Result<Self, Error> {
        let mut r = Reader::new(der);
        let mut s = r.sequence()?;
        let algorithm = AlgorithmIdentifier::read(&mut s)?;
        let encrypted_data = s.octet_string()?;
        s.finish()?;
        r.finish()?;
        Ok(Self {
            algorithm,
            encrypted_data,
        })
    }

    /// Decrypts and returns the plaintext `PrivateKeyInfo` (DER, protected
    /// memory).
    ///
    /// # Errors
    ///
    /// As [`Pbes2::from_algorithm`] and [`decrypt`].
    pub fn decrypt(&self, password: &[u8], limits: &DecryptLimits) -> Result<SecretBytes, Error> {
        let params = Pbes2::from_algorithm(&self.algorithm)?;
        decrypt(&params, password, self.encrypted_data, limits)
    }
}

/// Encrypts a `PrivateKeyInfo` (plaintext DER) as an `EncryptedPrivateKeyInfo`.
///
/// # Errors
///
/// As [`encrypt`].
pub fn encrypt_private_key_info(
    params: &Pbes2Params,
    password: &[u8],
    pkcs8: &[u8],
) -> Result<Vec<u8>, Error> {
    let (alg, ct) = encrypt(params, password, pkcs8)?;
    der::to_vec(&Constructed {
        tag: Tag::SEQUENCE,
        items: &[&der::Raw(&alg), &OctetString(&ct)],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reduced iterations to keep the tests fast.
    fn quick(prf: Prf, cipher: Cipher) -> Pbes2Params {
        Pbes2Params {
            kdf: Kdf::Pbkdf2 { prf, iterations: 3 },
            cipher,
            salt_len: 16,
        }
    }

    /// Round trip for each PRF and each AES, all plaintext sizes
    /// around one block.
    #[test]
    fn round_trip() {
        let mut all: Vec<Pbes2Params> = PRFS
            .iter()
            .map(|(p, _, _)| quick(*p, Cipher::Aes256Cbc))
            .collect();
        all.push(quick(Prf::HmacSha256, Cipher::Aes128Cbc));
        all.push(quick(Prf::HmacSha256, Cipher::Aes192Cbc));
        for params in &all {
            for len in [0usize, 1, 15, 16, 17, 48] {
                let plain = vec![0xA5u8; len];
                let der = encrypt_private_key_info(params, b"pw", &plain).unwrap();
                let info = EncryptedPrivateKeyInfo::parse(&der).unwrap();
                let p = Pbes2::from_algorithm(&info.algorithm).unwrap();
                assert_eq!(p.kdf, params.kdf);
                assert_eq!(p.cipher, params.cipher);
                let out = info.decrypt(b"pw", &DecryptLimits::default()).unwrap();
                assert!(out.ct_eq(&plain), "{params:?} {len}");
                // Wrong password: failure, or (padding valid by chance,
                // about once in 256: PBES2 does not authenticate) a different
                // plaintext, which PKCS#8 reading then rejects.
                match info.decrypt(b"pW", &DecryptLimits::default()) {
                    Err(e) => assert_eq!(e, Error::DecryptionFailed),
                    Ok(garbage) => assert!(!garbage.ct_eq(&plain)),
                }
            }
        }
    }

    /// Bounds: iterations beyond the limit, salt too short.
    #[test]
    fn limits() {
        let p = quick(Prf::HmacSha256, Cipher::Aes128Cbc);
        let der = encrypt_private_key_info(&p, b"pw", b"x").unwrap();
        let info = EncryptedPrivateKeyInfo::parse(&der).unwrap();
        let tight = DecryptLimits {
            max_pbkdf2_iterations: 2,
            ..DecryptLimits::default()
        };
        assert_eq!(info.decrypt(b"pw", &tight).err(), Some(Error::KdfLimit));
        let short_salt = Pbes2Params { salt_len: 4, ..p };
        assert_eq!(
            encrypt_private_key_info(&short_salt, b"pw", b"x").err(),
            Some(Error::KdfLimit)
        );
    }

    /// PBES2 salt shorter than 8 bytes: refused when reading (RFC 8018
    /// §4.1).
    #[test]
    fn short_salt_is_refused_when_reading() {
        let p = quick(Prf::HmacSha256, Cipher::Aes128Cbc);
        for (len, ok) in [(0usize, false), (7, false), (8, true)] {
            let salt = vec![0x22; len];
            let der = der::to_vec(&Pbes2Der {
                params: &p,
                salt: &salt,
                iv: &[0; 16],
            })
            .unwrap();
            let alg = AlgorithmIdentifier::read(&mut Reader::new(&der)).unwrap();
            let got = Pbes2::from_algorithm(&alg);
            if ok {
                assert_eq!(got.unwrap().salt.len(), len);
            } else {
                assert_eq!(got.err(), Some(Error::KdfLimit), "{len}");
            }
        }
    }

    /// Ciphertext of invalid length: refused before any derivation (here,
    /// the iteration bound would be exceeded if derivation took place).
    #[test]
    fn length_checked_before_derivation() {
        let params = Pbes2 {
            kdf: Kdf::Pbkdf2 {
                prf: Prf::HmacSha256,
                iterations: 1_000,
            },
            salt: &[0; 8],
            cipher: Cipher::Aes128Cbc,
            iv: &[0; 16],
        };
        let tight = DecryptLimits {
            max_pbkdf2_iterations: 1,
            ..DecryptLimits::default()
        };
        for ct in [&[][..], &[0u8; 15], &[0u8; 17]] {
            assert_eq!(
                decrypt(&params, b"pw", ct, &tight).err(),
                Some(Error::DecryptionFailed)
            );
        }
        assert_eq!(
            decrypt(&params, b"pw", &[0u8; 16], &tight).err(),
            Some(Error::KdfLimit)
        );
    }

    /// Proscribed schemes: `Prohibited` refusal.
    #[test]
    fn prohibited_schemes() {
        for (oid, _) in PROHIBITED {
            assert!(!oid.as_bytes().is_empty());
            let alg_der = der::to_vec(&AlgId {
                oid,
                params: AlgParams::Null,
            })
            .unwrap();
            let mut r = Reader::new(&alg_der);
            let alg = AlgorithmIdentifier::read(&mut r).unwrap();
            assert!(
                matches!(
                    Pbes2::from_algorithm(&alg),
                    Err(Error::Crypto(crypto_core::Error::Prohibited { .. }))
                ),
                "{oid}"
            );
        }
    }
}
