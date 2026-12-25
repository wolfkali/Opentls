//! The OpenTLS envelope codec (`docs/specs/envelope.md`).
//!
//! Framing only: header (magic, version, kind, algorithm) and
//! length-prefixed fields, with the bounds of each kind and algorithm. No
//! cryptography here: `sign.rs` and `seal.rs` give the fields their meaning.
//! Parsing is strict: unknown version, kind or algorithm, an algorithm of
//! another kind, a wrong field count or length, invalid Argon2id parameters
//! and trailing bytes are refused; an accepted input re-encodes to itself.
//!
//! Validation: this module's tests (vectors and every refusal); fuzz target
//! `opentls_envelope`.

use crate::error::{Error, Result};
use crate::kem::KemAlgorithm;
use core::ops::RangeInclusive;
use crypto_core::pqc::hbs::{HSS_MAX_SIGNATURE_LEN, XMSS_MAX_SIGNATURE_LEN};
use crypto_core::pqc::{CompositeMlDsaParams, FnDsaParams, SlhDsaParams};

/// Magic bytes ("OTLS").
const MAGIC: [u8; 4] = *b"OTLS";
/// Format version.
const VERSION: u8 = 1;
/// Header size: magic, version, kind, algorithm.
const HEADER_LEN: usize = 8;
/// Size of a field length.
const LEN_LEN: usize = 4;

/// Largest sealed plaintext (1 GiB).
pub(crate) const MAX_SEALED_PLAINTEXT: usize = 1 << 30;
/// AEAD tag size.
pub(crate) const TAG_LEN: usize = 16;
/// Key id size.
pub(crate) const KEY_ID_LEN: usize = 8;
/// AEAD nonce size.
pub(crate) const NONCE_LEN: usize = 12;
/// Sealing key size.
pub(crate) const SEALING_KEY_LEN: usize = 32;
/// Argon2id output size (password hash, wrapping key).
pub(crate) const HASH_LEN: usize = 32;
/// Encoded Argon2id parameters size.
const ARGON2_PARAMS_LEN: usize = 12;
/// Salt bounds (password hash, protected key).
const SALT: RangeInclusive<usize> = 16..=64;
/// Largest envelope.
const MAX_ENVELOPE: usize = MAX_SEALED_PLAINTEXT + 64;

/// Kind of an [`Envelope`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EnvelopeKind {
    /// Data sealed by a [`SealingKey`](crate::SealingKey).
    Sealed,
    /// A detached [`Signature`](crate::Signature).
    Signature,
    /// A [`PasswordHash`](crate::PasswordHash).
    PasswordHash,
    /// A sealing key protected by a password
    /// ([`SealingKey::to_protected`](crate::SealingKey::to_protected)).
    ProtectedKey,
    /// A KEM decapsulation key protected by a password
    /// ([`DecapsulationKey::to_protected`](crate::DecapsulationKey::to_protected)).
    ProtectedKemKey,
}

impl EnvelopeKind {
    /// Wire code.
    const fn code(self) -> u8 {
        match self {
            Self::Sealed => 0x01,
            Self::Signature => 0x02,
            Self::PasswordHash => 0x03,
            Self::ProtectedKey => 0x04,
            Self::ProtectedKemKey => 0x05,
        }
    }

    /// Kind of a wire code.
    const fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            0x01 => Self::Sealed,
            0x02 => Self::Signature,
            0x03 => Self::PasswordHash,
            0x04 => Self::ProtectedKey,
            0x05 => Self::ProtectedKemKey,
            _ => return None,
        })
    }
}

/// Algorithm registry (`envelope.md` §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Algorithm {
    /// AES-256-GCM-SIV.
    Aes256GcmSiv,
    /// ECDSA P-256 with SHA-256 (DER, RFC 6979).
    EcdsaP256Sha256,
    /// ECDSA P-384 with SHA-384 (DER, RFC 6979).
    EcdsaP384Sha384,
    /// Pure Ed25519.
    Ed25519,
    /// Pure Ed448.
    Ed448,
    /// ML-DSA-44.
    MlDsa44,
    /// ML-DSA-65.
    MlDsa65,
    /// ML-DSA-87.
    MlDsa87,
    /// RSASSA-PSS, SHA-256, MGF1-SHA-256, 32-byte salt.
    RsaPssSha256,
    /// SLH-DSA (FIPS 205, pure, empty context, hedged), one of the twelve
    /// parameter sets.
    SlhDsa(SlhDsaParams),
    /// FN-DSA (Falcon round 3, padded signatures, hedged), one of the two
    /// parameter sets.
    FnDsa(FnDsaParams),
    /// Composite ML-DSA (RFC 10073, empty context), one of the fifteen
    /// variants.
    CompositeMlDsa(CompositeMlDsaParams),
    /// HSS / LMS (RFC 8554, SP 800-208), verification only.
    Hss,
    /// XMSS (RFC 8391, SP 800-208), verification only.
    Xmss,
    /// XMSS^MT (RFC 8391, SP 800-208), verification only.
    XmssMt,
    /// Argon2id password hash.
    Argon2id,
    /// Argon2id-derived key wrapping with AES-256-GCM-SIV.
    Argon2idAes256GcmSiv,
    /// A KEM decapsulation key of this algorithm, wrapped under an
    /// Argon2id-derived key with AES-256-GCM-SIV.
    KemKey(KemAlgorithm),
}

/// Every algorithm, for lookups.
const ALGORITHMS: [Algorithm; 59] = [
    Algorithm::Aes256GcmSiv,
    Algorithm::EcdsaP256Sha256,
    Algorithm::EcdsaP384Sha384,
    Algorithm::Ed25519,
    Algorithm::Ed448,
    Algorithm::MlDsa44,
    Algorithm::MlDsa65,
    Algorithm::MlDsa87,
    Algorithm::RsaPssSha256,
    Algorithm::SlhDsa(SlhDsaParams::Sha2_128s),
    Algorithm::SlhDsa(SlhDsaParams::Sha2_128f),
    Algorithm::SlhDsa(SlhDsaParams::Sha2_192s),
    Algorithm::SlhDsa(SlhDsaParams::Sha2_192f),
    Algorithm::SlhDsa(SlhDsaParams::Sha2_256s),
    Algorithm::SlhDsa(SlhDsaParams::Sha2_256f),
    Algorithm::SlhDsa(SlhDsaParams::Shake128s),
    Algorithm::SlhDsa(SlhDsaParams::Shake128f),
    Algorithm::SlhDsa(SlhDsaParams::Shake192s),
    Algorithm::SlhDsa(SlhDsaParams::Shake192f),
    Algorithm::SlhDsa(SlhDsaParams::Shake256s),
    Algorithm::SlhDsa(SlhDsaParams::Shake256f),
    Algorithm::FnDsa(FnDsaParams::FnDsa512),
    Algorithm::FnDsa(FnDsaParams::FnDsa1024),
    Algorithm::CompositeMlDsa(CompositeMlDsaParams::MlDsa44Rsa2048Pss),
    Algorithm::CompositeMlDsa(CompositeMlDsaParams::MlDsa44Rsa2048Pkcs15),
    Algorithm::CompositeMlDsa(CompositeMlDsaParams::MlDsa44Ed25519),
    Algorithm::CompositeMlDsa(CompositeMlDsaParams::MlDsa44EcdsaP256),
    Algorithm::CompositeMlDsa(CompositeMlDsaParams::MlDsa65Rsa3072Pss),
    Algorithm::CompositeMlDsa(CompositeMlDsaParams::MlDsa65Rsa3072Pkcs15),
    Algorithm::CompositeMlDsa(CompositeMlDsaParams::MlDsa65Rsa4096Pss),
    Algorithm::CompositeMlDsa(CompositeMlDsaParams::MlDsa65Rsa4096Pkcs15),
    Algorithm::CompositeMlDsa(CompositeMlDsaParams::MlDsa65EcdsaP256),
    Algorithm::CompositeMlDsa(CompositeMlDsaParams::MlDsa65EcdsaP384),
    Algorithm::CompositeMlDsa(CompositeMlDsaParams::MlDsa65Ed25519),
    Algorithm::CompositeMlDsa(CompositeMlDsaParams::MlDsa87EcdsaP384),
    Algorithm::CompositeMlDsa(CompositeMlDsaParams::MlDsa87Ed448),
    Algorithm::CompositeMlDsa(CompositeMlDsaParams::MlDsa87Rsa3072Pss),
    Algorithm::CompositeMlDsa(CompositeMlDsaParams::MlDsa87Rsa4096Pss),
    Algorithm::Hss,
    Algorithm::Xmss,
    Algorithm::XmssMt,
    Algorithm::Argon2id,
    Algorithm::Argon2idAes256GcmSiv,
    Algorithm::KemKey(KemAlgorithm::MlKem512),
    Algorithm::KemKey(KemAlgorithm::MlKem768),
    Algorithm::KemKey(KemAlgorithm::MlKem1024),
    Algorithm::KemKey(KemAlgorithm::Hqc1),
    Algorithm::KemKey(KemAlgorithm::Hqc3),
    Algorithm::KemKey(KemAlgorithm::Hqc5),
    Algorithm::KemKey(KemAlgorithm::McEliece348864),
    Algorithm::KemKey(KemAlgorithm::McEliece348864f),
    Algorithm::KemKey(KemAlgorithm::McEliece460896),
    Algorithm::KemKey(KemAlgorithm::McEliece460896f),
    Algorithm::KemKey(KemAlgorithm::McEliece6688128),
    Algorithm::KemKey(KemAlgorithm::McEliece6688128f),
    Algorithm::KemKey(KemAlgorithm::McEliece6960119),
    Algorithm::KemKey(KemAlgorithm::McEliece6960119f),
    Algorithm::KemKey(KemAlgorithm::McEliece8192128),
    Algorithm::KemKey(KemAlgorithm::McEliece8192128f),
];

impl Algorithm {
    /// Wire code.
    const fn code(self) -> u16 {
        match self {
            Self::Aes256GcmSiv => 0x0001,
            Self::EcdsaP256Sha256 => 0x0101,
            Self::EcdsaP384Sha384 => 0x0102,
            Self::Ed25519 => 0x0103,
            Self::Ed448 => 0x0104,
            Self::MlDsa44 => 0x0105,
            Self::MlDsa65 => 0x0106,
            Self::MlDsa87 => 0x0107,
            Self::RsaPssSha256 => 0x0108,
            Self::SlhDsa(p) => match p {
                SlhDsaParams::Sha2_128s => 0x0109,
                SlhDsaParams::Sha2_128f => 0x010A,
                SlhDsaParams::Sha2_192s => 0x010B,
                SlhDsaParams::Sha2_192f => 0x010C,
                SlhDsaParams::Sha2_256s => 0x010D,
                SlhDsaParams::Sha2_256f => 0x010E,
                SlhDsaParams::Shake128s => 0x010F,
                SlhDsaParams::Shake128f => 0x0110,
                SlhDsaParams::Shake192s => 0x0111,
                SlhDsaParams::Shake192f => 0x0112,
                SlhDsaParams::Shake256s => 0x0113,
                SlhDsaParams::Shake256f => 0x0114,
            },
            Self::FnDsa(p) => match p {
                FnDsaParams::FnDsa512 => 0x0115,
                FnDsaParams::FnDsa1024 => 0x0116,
            },
            // RFC 10073 OID order (1.3.6.1.5.5.7.6.37 to .53).
            Self::CompositeMlDsa(p) => match p {
                CompositeMlDsaParams::MlDsa44Rsa2048Pss => 0x0117,
                CompositeMlDsaParams::MlDsa44Rsa2048Pkcs15 => 0x0118,
                CompositeMlDsaParams::MlDsa44Ed25519 => 0x0119,
                CompositeMlDsaParams::MlDsa44EcdsaP256 => 0x011A,
                CompositeMlDsaParams::MlDsa65Rsa3072Pss => 0x011B,
                CompositeMlDsaParams::MlDsa65Rsa3072Pkcs15 => 0x011C,
                CompositeMlDsaParams::MlDsa65Rsa4096Pss => 0x011D,
                CompositeMlDsaParams::MlDsa65Rsa4096Pkcs15 => 0x011E,
                CompositeMlDsaParams::MlDsa65EcdsaP256 => 0x011F,
                CompositeMlDsaParams::MlDsa65EcdsaP384 => 0x0120,
                CompositeMlDsaParams::MlDsa65Ed25519 => 0x0121,
                CompositeMlDsaParams::MlDsa87EcdsaP384 => 0x0122,
                CompositeMlDsaParams::MlDsa87Ed448 => 0x0123,
                CompositeMlDsaParams::MlDsa87Rsa3072Pss => 0x0124,
                CompositeMlDsaParams::MlDsa87Rsa4096Pss => 0x0125,
                // A variant added to the core later has no code until it is
                // registered here; 0 is never parsed.
                _ => 0,
            },
            Self::Hss => 0x0126,
            Self::Xmss => 0x0127,
            Self::XmssMt => 0x0128,
            Self::Argon2id => 0x0201,
            Self::Argon2idAes256GcmSiv => 0x0301,
            Self::KemKey(k) => 0x0500 | k.code(),
        }
    }

    /// The only kind this algorithm is valid with.
    const fn kind(self) -> EnvelopeKind {
        match self {
            Self::Aes256GcmSiv => EnvelopeKind::Sealed,
            Self::Argon2id => EnvelopeKind::PasswordHash,
            Self::Argon2idAes256GcmSiv => EnvelopeKind::ProtectedKey,
            Self::KemKey(_) => EnvelopeKind::ProtectedKemKey,
            _ => EnvelopeKind::Signature,
        }
    }

    /// Signature size bounds (signature algorithms only).
    const fn signature_len(self) -> RangeInclusive<usize> {
        match self {
            Self::EcdsaP256Sha256 => 8..=72,
            Self::EcdsaP384Sha384 => 8..=104,
            Self::Ed25519 => 64..=64,
            Self::Ed448 => 114..=114,
            Self::MlDsa44 => 2420..=2420,
            Self::MlDsa65 => 3309..=3309,
            Self::MlDsa87 => 4627..=4627,
            Self::RsaPssSha256 => 256..=1024,
            // FIPS 205 table 2: 7856 (128s) to 49,856 (256f) bytes.
            Self::SlhDsa(p) => p.sig_len()..=p.sig_len(),
            // Padded format: fixed size (666, 1280).
            Self::FnDsa(p) => p.sig_len()..=p.sig_len(),
            Self::CompositeMlDsa(p) => composite_signature_len(p),
            // Parsed strictly by the core; the caps bound the work.
            Self::Hss => 1..=HSS_MAX_SIGNATURE_LEN,
            Self::Xmss | Self::XmssMt => 1..=XMSS_MAX_SIGNATURE_LEN,
            _ => 0..=0,
        }
    }

    /// Algorithm of a wire code.
    fn from_code(code: u16) -> Option<Self> {
        ALGORITHMS.into_iter().find(|a| a.code() == code)
    }
}

/// Composite ML-DSA signature size: the ML-DSA signature followed by the
/// classical one (RFC 10073 §4.2): DER ECDSA, raw EdDSA, or RSA of the
/// modulus size.
const fn composite_signature_len(p: CompositeMlDsaParams) -> RangeInclusive<usize> {
    use CompositeMlDsaParams as C;
    let m = p.mldsa().sig_len();
    let (min, max) = match p {
        C::MlDsa44Rsa2048Pss | C::MlDsa44Rsa2048Pkcs15 => (256, 256),
        C::MlDsa65Rsa3072Pss | C::MlDsa65Rsa3072Pkcs15 | C::MlDsa87Rsa3072Pss => (384, 384),
        C::MlDsa65Rsa4096Pss | C::MlDsa65Rsa4096Pkcs15 | C::MlDsa87Rsa4096Pss => (512, 512),
        C::MlDsa44Ed25519 | C::MlDsa65Ed25519 => (64, 64),
        C::MlDsa87Ed448 => (114, 114),
        C::MlDsa44EcdsaP256 | C::MlDsa65EcdsaP256 => (8, 72),
        C::MlDsa65EcdsaP384 | C::MlDsa87EcdsaP384 => (8, 104),
        // Unregistered variant: no signature fits.
        _ => return 0..=0,
    };
    m + min..=m + max
}

/// Field bounds of `kind` with `algorithm`, in order.
fn field_bounds(kind: EnvelopeKind, algorithm: Algorithm) -> Vec<RangeInclusive<usize>> {
    let fixed = |n: usize| n..=n;
    match kind {
        EnvelopeKind::Sealed => vec![
            fixed(KEY_ID_LEN),
            fixed(NONCE_LEN),
            TAG_LEN..=MAX_SEALED_PLAINTEXT + TAG_LEN,
        ],
        EnvelopeKind::Signature => vec![algorithm.signature_len()],
        EnvelopeKind::PasswordHash => vec![fixed(ARGON2_PARAMS_LEN), SALT, fixed(HASH_LEN)],
        EnvelopeKind::ProtectedKey => vec![
            fixed(ARGON2_PARAMS_LEN),
            SALT,
            fixed(KEY_ID_LEN),
            fixed(NONCE_LEN),
            fixed(SEALING_KEY_LEN + TAG_LEN),
        ],
        EnvelopeKind::ProtectedKemKey => {
            let wrapped = match algorithm {
                Algorithm::KemKey(k) => k.private_key_len() + TAG_LEN,
                _ => 0,
            };
            vec![
                fixed(ARGON2_PARAMS_LEN),
                SALT,
                fixed(NONCE_LEN),
                fixed(wrapped),
            ]
        }
    }
}

/// Argon2id cost parameters (`envelope.md` §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Argon2Cost {
    /// Memory, KiB.
    pub(crate) memory_kib: u32,
    /// Passes.
    pub(crate) passes: u32,
    /// Lanes.
    pub(crate) lanes: u32,
}

impl Argon2Cost {
    /// 64 MiB, 3 passes, 4 lanes (RFC 9106 §4, second setting).
    pub(crate) const STANDARD: Self = Self {
        memory_kib: 65_536,
        passes: 3,
        lanes: 4,
    };
    /// 128 MiB, 4 passes, 4 lanes.
    pub(crate) const SOVEREIGN: Self = Self {
        memory_kib: 131_072,
        passes: 4,
        lanes: 4,
    };

    /// Checks the bounds of `envelope.md` §2.
    pub(crate) fn check(self) -> Result<Self> {
        let ok = (19_456..=1_048_576).contains(&self.memory_kib)
            && (2..=16).contains(&self.passes)
            && (1..=16).contains(&self.lanes)
            && u64::from(self.memory_kib) >= 8 * u64::from(self.lanes);
        if ok {
            Ok(self)
        } else {
            Err(Error::invalid("Argon2id parameters out of bounds"))
        }
    }

    /// 12-byte encoding.
    pub(crate) fn encode(self) -> [u8; ARGON2_PARAMS_LEN] {
        let mut out = [0u8; ARGON2_PARAMS_LEN];
        for (chunk, v) in out
            .chunks_exact_mut(4)
            .zip([self.memory_kib, self.passes, self.lanes])
        {
            chunk.copy_from_slice(&v.to_be_bytes());
        }
        out
    }

    /// Reads and checks the 12-byte encoding.
    pub(crate) fn decode(b: &[u8]) -> Result<Self> {
        let word = |i: usize| -> Result<u32> {
            b.get(i..i + 4)
                .and_then(|s| <[u8; 4]>::try_from(s).ok())
                .map(u32::from_be_bytes)
                .ok_or_else(|| Error::invalid("truncated Argon2id parameters"))
        };
        if b.len() != ARGON2_PARAMS_LEN {
            return Err(Error::invalid("Argon2id parameters must be 12 bytes"));
        }
        Self {
            memory_kib: word(0)?,
            passes: word(4)?,
            lanes: word(8)?,
        }
        .check()
    }
}

/// A self-describing OpenTLS envelope: sealed data, signature, password
/// hash or protected key (`docs/specs/envelope.md`).
///
/// Parsing is strict: an unknown version, kind or algorithm, a wrong field
/// size and trailing bytes are refused
/// ([`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput)).
///
/// ```
/// use opentls::{Envelope, EnvelopeKind, SealingKey};
///
/// let key = SealingKey::generate()?;
/// let bytes = key.seal(b"secret", b"context")?.to_bytes();
/// let envelope = Envelope::from_bytes(&bytes)?;
/// assert_eq!(envelope.kind(), EnvelopeKind::Sealed);
/// assert_eq!(envelope.key_id(), Some(key.id()));
/// assert!(Envelope::from_bytes(&bytes[..bytes.len() - 1]).is_err());
/// # Ok::<(), opentls::Error>(())
/// ```
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Envelope {
    /// Kind.
    kind: EnvelopeKind,
    /// Algorithm (valid for `kind`).
    algorithm: Algorithm,
    /// Fields, within their bounds.
    fields: Vec<Vec<u8>>,
}

impl core::fmt::Debug for Envelope {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Envelope")
            .field("kind", &self.kind)
            .field("algorithm", &self.algorithm)
            .field("len", &self.encoded_len())
            .finish()
    }
}

impl Envelope {
    /// Parses an envelope (`envelope.md` §4).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput) for any
    /// input that is not exactly one valid version-1 envelope.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_ENVELOPE {
            return Err(Error::invalid("envelope too large"));
        }
        let (header, mut rest) = bytes
            .split_first_chunk::<HEADER_LEN>()
            .ok_or_else(|| Error::invalid("truncated envelope header"))?;
        let [m0, m1, m2, m3, version, kind, a0, a1] = *header;
        if [m0, m1, m2, m3] != MAGIC {
            return Err(Error::invalid("not an OpenTLS envelope"));
        }
        if version != VERSION {
            return Err(Error::invalid("unsupported envelope version"));
        }
        let kind =
            EnvelopeKind::from_code(kind).ok_or_else(|| Error::invalid("unknown envelope kind"))?;
        let algorithm = Algorithm::from_code(u16::from_be_bytes([a0, a1]))
            .ok_or_else(|| Error::invalid("unknown envelope algorithm"))?;
        let bounds = check_kind(kind, algorithm)?;
        let mut fields = Vec::with_capacity(bounds.len());
        for range in &bounds {
            let (len, tail) = rest
                .split_first_chunk::<LEN_LEN>()
                .ok_or_else(|| Error::invalid("truncated envelope field"))?;
            let len = usize::try_from(u32::from_be_bytes(*len))
                .map_err(|_| Error::invalid("envelope field too large"))?;
            if !range.contains(&len) {
                return Err(Error::invalid("envelope field length out of bounds"));
            }
            let (value, tail) = tail
                .split_at_checked(len)
                .ok_or_else(|| Error::invalid("truncated envelope field"))?;
            fields.push(value.to_vec());
            rest = tail;
        }
        if !rest.is_empty() {
            return Err(Error::invalid("trailing bytes after the envelope"));
        }
        let env = Self {
            kind,
            algorithm,
            fields,
        };
        env.check_params()?;
        Ok(env)
    }

    /// Encoding (`envelope.md` §1).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        self.encode_prefix(self.fields.len(), &mut out);
        out
    }

    /// Kind of the envelope.
    #[must_use]
    pub const fn kind(&self) -> EnvelopeKind {
        self.kind
    }

    /// Identifier of the sealing key, for sealed data and protected keys
    /// (`None` for the other kinds): selects the key to open with.
    #[must_use]
    pub fn key_id(&self) -> Option<[u8; KEY_ID_LEN]> {
        let index = match self.kind {
            EnvelopeKind::Sealed => 0,
            EnvelopeKind::ProtectedKey => 2,
            _ => return None,
        };
        self.field(index)
            .and_then(|f| <[u8; KEY_ID_LEN]>::try_from(f).ok())
    }

    /// New envelope; the fields are checked as when parsing.
    pub(crate) fn new(
        kind: EnvelopeKind,
        algorithm: Algorithm,
        fields: Vec<Vec<u8>>,
    ) -> Result<Self> {
        let bounds = check_kind(kind, algorithm)?;
        if bounds.len() != fields.len()
            || bounds
                .iter()
                .zip(&fields)
                .any(|(r, f)| !r.contains(&f.len()))
        {
            return Err(Error::invalid("envelope field length out of bounds"));
        }
        let env = Self {
            kind,
            algorithm,
            fields,
        };
        env.check_params()?;
        Ok(env)
    }

    /// Algorithm.
    pub(crate) const fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// Field `index` (bounds already checked).
    pub(crate) fn field(&self, index: usize) -> Option<&[u8]> {
        self.fields.get(index).map(Vec::as_slice)
    }

    /// Encoding of the header and of the first `count` fields.
    #[cfg(test)]
    pub(crate) fn prefix(&self, count: usize) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_prefix(count, &mut out);
        out
    }

    /// Encoding of the header and the first `count` fields into `out`.
    fn encode_prefix(&self, count: usize, out: &mut Vec<u8>) {
        encode_parts(
            self.kind,
            self.algorithm,
            self.fields.iter().take(count).map(Vec::as_slice),
            out,
        );
    }

    /// Size of the encoding.
    fn encoded_len(&self) -> usize {
        HEADER_LEN + self.fields.iter().map(|f| LEN_LEN + f.len()).sum::<usize>()
    }

    /// Checks the Argon2id parameters of password hashes and protected keys.
    fn check_params(&self) -> Result<()> {
        if matches!(
            self.kind,
            EnvelopeKind::PasswordHash | EnvelopeKind::ProtectedKey | EnvelopeKind::ProtectedKemKey
        ) {
            Argon2Cost::decode(self.field(0).unwrap_or_default())?;
        }
        Ok(())
    }
}

/// Encoding of a header and of `fields` (all or the first ones): the AEAD
/// associated data of sealed data and protected keys is such a prefix
/// (`envelope.md` §5).
pub(crate) fn prefix_of(kind: EnvelopeKind, algorithm: Algorithm, fields: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_parts(kind, algorithm, fields.iter().copied(), &mut out);
    out
}

/// Appends the header and `fields` to `out`.
fn encode_parts<'a>(
    kind: EnvelopeKind,
    algorithm: Algorithm,
    fields: impl Iterator<Item = &'a [u8]>,
    out: &mut Vec<u8>,
) {
    out.extend_from_slice(&MAGIC);
    out.push(VERSION);
    out.push(kind.code());
    out.extend_from_slice(&algorithm.code().to_be_bytes());
    for f in fields {
        // Field lengths are bounded by 2^30 + 16 (checked on construction
        // and by the callers), so they fit in 32 bits.
        let len = u32::try_from(f.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(f);
    }
}

/// Field bounds of `kind` with `algorithm`, refusing an algorithm of
/// another kind.
fn check_kind(kind: EnvelopeKind, algorithm: Algorithm) -> Result<Vec<RangeInclusive<usize>>> {
    if algorithm.kind() != kind {
        return Err(Error::invalid(
            "envelope algorithm not valid for the envelope kind",
        ));
    }
    Ok(field_bounds(kind, algorithm))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ErrorKind;

    /// Encodes a raw envelope (header fields and values) without checks.
    fn raw(version: u8, kind: u8, alg: u16, fields: &[&[u8]]) -> Vec<u8> {
        let mut out = b"OTLS".to_vec();
        out.push(version);
        out.push(kind);
        out.extend_from_slice(&alg.to_be_bytes());
        for f in fields {
            out.extend_from_slice(&u32::try_from(f.len()).unwrap().to_be_bytes());
            out.extend_from_slice(f);
        }
        out
    }

    /// A valid sealed envelope.
    fn sealed() -> Vec<u8> {
        raw(1, 1, 1, &[&[1; 8], &[2; 12], &[3; 20]])
    }

    fn refused(b: &[u8]) {
        let e = Envelope::from_bytes(b).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e}");
    }

    #[test]
    fn sealed_vector_round_trip() {
        let b = sealed();
        // Known layout: header then three length-prefixed fields.
        assert_eq!(
            &b[..16],
            &[
                0x4F, 0x54, 0x4C, 0x53, 0x01, 0x01, 0x00, 0x01, 0, 0, 0, 8, 1, 1, 1, 1
            ]
        );
        let e = Envelope::from_bytes(&b).unwrap();
        assert_eq!(e.kind(), EnvelopeKind::Sealed);
        assert_eq!(e.key_id(), Some([1; 8]));
        assert_eq!(e.to_bytes(), b);
        assert_eq!(e.prefix(2), b[..36].to_vec());
        assert_eq!(
            prefix_of(
                EnvelopeKind::Sealed,
                Algorithm::Aes256GcmSiv,
                &[&[1; 8], &[2; 12]]
            ),
            b[..36].to_vec()
        );
        assert!(!format!("{e:?}").contains("[3"));
    }

    #[test]
    fn every_refusal() {
        let good = sealed();
        refused(&[]);
        refused(&good[..7]);
        // Wrong magic.
        let mut b = good.clone();
        b[0] = b'X';
        refused(&b);
        // Unknown version (0 and 2).
        for v in [0, 2] {
            let mut b = good.clone();
            b[4] = v;
            refused(&b);
        }
        // Unknown kind.
        let mut b = good.clone();
        b[5] = 9;
        refused(&b);
        // Unknown algorithm, algorithm of another kind.
        refused(&raw(1, 1, 0x0002, &[&[1; 8], &[2; 12], &[3; 20]]));
        refused(&raw(1, 1, 0x0103, &[&[1; 8], &[2; 12], &[3; 20]]));
        refused(&raw(1, 2, 0x0001, &[&[0; 64]]));
        // Wrong field lengths, missing field.
        refused(&raw(1, 1, 1, &[&[1; 7], &[2; 12], &[3; 20]]));
        refused(&raw(1, 1, 1, &[&[1; 8], &[2; 12], &[3; 15]]));
        refused(&raw(1, 1, 1, &[&[1; 8], &[2; 12]]));
        refused(&raw(1, 2, 0x0103, &[&[0; 63]]));
        refused(&raw(1, 2, 0x0106, &[&[0; 3308]]));
        // Trailing bytes, truncation.
        let mut b = good.clone();
        b.push(0);
        refused(&b);
        refused(&good[..good.len() - 1]);
        // A length announcing more than the input.
        let mut b = good;
        b[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
        refused(&b);
    }

    #[test]
    fn argon2_parameters_bounds() {
        let ok = Argon2Cost {
            memory_kib: 19_456,
            passes: 2,
            lanes: 1,
        };
        let hash = |c: Argon2Cost| raw(1, 3, 0x0201, &[&c.encode(), &[0; 16], &[0; 32]]);
        assert!(Envelope::from_bytes(&hash(ok)).is_ok());
        assert!(Envelope::from_bytes(&hash(Argon2Cost::STANDARD)).is_ok());
        for bad in [
            Argon2Cost {
                memory_kib: 19_455,
                ..ok
            },
            Argon2Cost { passes: 1, ..ok },
            Argon2Cost { passes: 17, ..ok },
            Argon2Cost { lanes: 0, ..ok },
            Argon2Cost { lanes: 17, ..ok },
            Argon2Cost {
                memory_kib: 1_048_577,
                ..ok
            },
        ] {
            refused(&hash(bad));
        }
        // Salt bounds.
        refused(&raw(1, 3, 0x0201, &[&ok.encode(), &[0; 15], &[0; 32]]));
        refused(&raw(1, 3, 0x0201, &[&ok.encode(), &[0; 65], &[0; 32]]));
        assert_eq!(Argon2Cost::decode(&ok.encode()).unwrap(), ok);
        assert!(Argon2Cost::decode(&[0; 11]).is_err());
    }

    #[test]
    fn construction_checks_like_parsing() {
        assert!(Envelope::new(EnvelopeKind::Sealed, Algorithm::Ed25519, vec![]).is_err());
        assert!(
            Envelope::new(
                EnvelopeKind::Signature,
                Algorithm::Ed25519,
                vec![vec![0; 63]]
            )
            .is_err()
        );
        let e = Envelope::new(
            EnvelopeKind::Signature,
            Algorithm::Ed25519,
            vec![vec![7; 64]],
        )
        .unwrap();
        assert_eq!(e.key_id(), None);
        assert_eq!(Envelope::from_bytes(&e.to_bytes()).unwrap(), e);
    }

    /// Registry: codes are unique and SLH-DSA envelopes carry exactly the
    /// FIPS 205 signature size of their set (`envelope.md` §3).
    #[test]
    fn registry_codes_and_slh_dsa_bounds() {
        let mut codes: Vec<u16> = ALGORITHMS.iter().map(|a| a.code()).collect();
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), ALGORITHMS.len());
        let sizes = [
            (0x0109, 7856),
            (0x010A, 17_088),
            (0x010B, 16_224),
            (0x010C, 35_664),
            (0x010D, 29_792),
            (0x010E, 49_856),
            (0x010F, 7856),
            (0x0110, 17_088),
            (0x0111, 16_224),
            (0x0112, 35_664),
            (0x0113, 29_792),
            (0x0114, 49_856),
        ];
        for (code, len) in sizes {
            let ok = raw(1, 2, code, &[&vec![0; len]]);
            let e = Envelope::from_bytes(&ok).unwrap();
            assert_eq!(e.kind(), EnvelopeKind::Signature);
            assert_eq!(e.to_bytes(), ok);
            refused(&raw(1, 2, code, &[&vec![0; len - 1]]));
            refused(&raw(1, 2, code, &[&vec![0; len + 1]]));
            // Valid only as a signature.
            refused(&raw(1, 1, code, &[&[1; 8], &[2; 12], &[3; 20]]));
        }
        refused(&raw(1, 2, 0x0129, &[&[0; 64]]));
    }

    /// Signature codes of decisions.md §1.35 (`envelope.md` §3): FN-DSA
    /// fixed sizes, composite ML-DSA bounds (ML-DSA signature plus the
    /// classical one), hash-based caps.
    #[test]
    fn pqc_signature_codes_and_bounds() {
        let ok = |code: u16, len: usize| {
            let b = raw(1, 2, code, &[&vec![0; len]]);
            let e = Envelope::from_bytes(&b).unwrap();
            assert_eq!(e.kind(), EnvelopeKind::Signature);
            assert_eq!(e.to_bytes(), b);
        };
        let no = |code: u16, len: usize| refused(&raw(1, 2, code, &[&vec![0; len]]));
        // FN-DSA-512 / 1024: exactly 666 / 1280 bytes.
        for (code, len) in [(0x0115, 666), (0x0116, 1280)] {
            ok(code, len);
            no(code, len - 1);
            no(code, len + 1);
        }
        // Composite: (code, min, max).
        for (code, min, max) in [
            (0x0117, 2420 + 256, 2420 + 256),
            (0x0118, 2420 + 256, 2420 + 256),
            (0x0119, 2420 + 64, 2420 + 64),
            (0x011A, 2420 + 8, 2420 + 72),
            (0x011B, 3309 + 384, 3309 + 384),
            (0x011C, 3309 + 384, 3309 + 384),
            (0x011D, 3309 + 512, 3309 + 512),
            (0x011E, 3309 + 512, 3309 + 512),
            (0x011F, 3309 + 8, 3309 + 72),
            (0x0120, 3309 + 8, 3309 + 104),
            (0x0121, 3309 + 64, 3309 + 64),
            (0x0122, 4627 + 8, 4627 + 104),
            (0x0123, 4627 + 114, 4627 + 114),
            (0x0124, 4627 + 384, 4627 + 384),
            (0x0125, 4627 + 512, 4627 + 512),
        ] {
            ok(code, min);
            ok(code, max);
            no(code, min - 1);
            no(code, max + 1);
        }
        // Hash-based, verification only: 1 byte to the core's caps.
        for (code, max) in [
            (0x0126, HSS_MAX_SIGNATURE_LEN),
            (0x0127, XMSS_MAX_SIGNATURE_LEN),
            (0x0128, XMSS_MAX_SIGNATURE_LEN),
        ] {
            ok(code, 1);
            ok(code, max);
            no(code, 0);
            no(code, max + 1);
        }
    }

    /// Protected KEM keys (kind 0x05, codes 0x0501 to 0x0510): Argon2id
    /// parameters, salt, nonce, wrapped key of the algorithm's size.
    #[test]
    fn protected_kem_key_layout() {
        let params = Argon2Cost::STANDARD.encode();
        for (i, &alg) in KemAlgorithm::ALL.iter().enumerate() {
            let code = 0x0501 + u16::try_from(i).unwrap();
            assert_eq!(Algorithm::KemKey(alg).code(), code);
            let wrapped = vec![0; alg.private_key_len() + TAG_LEN];
            let b = raw(1, 5, code, &[&params, &[1; 16], &[2; 12], &wrapped]);
            let e = Envelope::from_bytes(&b).unwrap();
            assert_eq!(e.kind(), EnvelopeKind::ProtectedKemKey);
            assert_eq!(e.key_id(), None);
            assert_eq!(e.to_bytes(), b);
            refused(&raw(
                1,
                5,
                code,
                &[&params, &[1; 16], &[2; 12], &wrapped[1..]],
            ));
            // Valid only with its kind.
            refused(&raw(1, 4, code, &[&params, &[1; 16], &[2; 12], &wrapped]));
            refused(&raw(1, 2, code, &[&wrapped]));
        }
        // Weak Argon2id parameters, unknown KEM code.
        let weak = Argon2Cost {
            memory_kib: 1024,
            passes: 1,
            lanes: 1,
        }
        .encode();
        let w = vec![0; KemAlgorithm::Hqc1.private_key_len() + TAG_LEN];
        refused(&raw(1, 5, 0x0504, &[&weak, &[1; 16], &[2; 12], &w]));
        refused(&raw(1, 5, 0x0511, &[&params, &[1; 16], &[2; 12], &w]));
        // A sealed-data algorithm with the KEM kind.
        refused(&raw(1, 5, 0x0001, &[&params, &[1; 16], &[2; 12], &w]));
    }
}
