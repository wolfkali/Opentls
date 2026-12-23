//! HPKE (RFC 9180), **`base` mode only**, solely for ECH (`tls-proto`,
//! decisions.md §1.20): bounded exception to the HPKE retirement (§1.12).
//! The name "HPKE" stays refused by `policy` in `compat-openssl` and `cli`,
//! which do not expose this module.
//!
//! - KEM: `DHKEM(X25519, HKDF-SHA256)` (0x0020) and
//!   `DHKEM(P-256, HKDF-SHA256)` (0x0010) (§4.1, uncompressed P-256 public
//!   keys, validated on the curve; all-zero X25519 output refused by
//!   `curve25519`).
//! - KDF: HKDF-SHA256 / SHA384 / SHA512 (0x0001–0x0003).
//! - AEAD: AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 (0x0001–0x0003);
//!   the "export only" AEAD (0xFFFF) is not supported.
//! - Context ([`Context`]): nonce = `base_nonce ⊕ seq`, sequence number
//!   incremented after each successful operation, refused before it
//!   overflows (§5.2). Key, nonce and secrets wiped on free.
//!
//! Tests: RFC 9180 appendix A.1.1, A.2.1 and A.3.1 vectors (module tests),
//! round trip and rejections.

use crate::Error;
use crate::aead::{AesGcm, ChaCha20Poly1305};
use crate::cipher::Aes;
use crate::curve25519::X25519PrivateKey;
use crate::digest::DigestAlgorithm;
use crate::ec::{EcCurve, EcPrivateKey, EcPublicKey};
use crate::kdf::{hkdf_expand, hkdf_extract};
use crate::secret::{SecretArray, SecretBytes};

/// Key encapsulation mechanism.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kem {
    /// `DHKEM(P-256, HKDF-SHA256)`.
    P256Sha256,
    /// `DHKEM(X25519, HKDF-SHA256)`.
    X25519Sha256,
}

impl Kem {
    /// IANA identifier.
    #[must_use]
    pub const fn id(self) -> u16 {
        match self {
            Self::P256Sha256 => 0x0010,
            Self::X25519Sha256 => 0x0020,
        }
    }

    /// KEM for identifier `id`, if supported.
    #[must_use]
    pub const fn from_id(id: u16) -> Option<Self> {
        match id {
            0x0010 => Some(Self::P256Sha256),
            0x0020 => Some(Self::X25519Sha256),
            _ => None,
        }
    }

    /// Encapsulated key size (`Nenc`) and public key size (`Npk`).
    #[must_use]
    pub const fn enc_len(self) -> usize {
        match self {
            Self::P256Sha256 => 65,
            Self::X25519Sha256 => 32,
        }
    }

    /// KEM suite identifier (`"KEM" ‖ kem_id`).
    fn suite_id(self) -> [u8; 5] {
        let [a, b] = self.id().to_be_bytes();
        [b'K', b'E', b'M', a, b]
    }
}

/// Key derivation function.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kdf {
    /// HKDF-SHA256.
    HkdfSha256,
    /// HKDF-SHA384.
    HkdfSha384,
    /// HKDF-SHA512.
    HkdfSha512,
}

impl Kdf {
    /// IANA identifier.
    #[must_use]
    pub const fn id(self) -> u16 {
        match self {
            Self::HkdfSha256 => 0x0001,
            Self::HkdfSha384 => 0x0002,
            Self::HkdfSha512 => 0x0003,
        }
    }

    /// KDF for identifier `id`, if supported.
    #[must_use]
    pub const fn from_id(id: u16) -> Option<Self> {
        match id {
            0x0001 => Some(Self::HkdfSha256),
            0x0002 => Some(Self::HkdfSha384),
            0x0003 => Some(Self::HkdfSha512),
            _ => None,
        }
    }

    /// Hash function.
    #[must_use]
    pub const fn digest(self) -> DigestAlgorithm {
        match self {
            Self::HkdfSha256 => DigestAlgorithm::Sha256,
            Self::HkdfSha384 => DigestAlgorithm::Sha384,
            Self::HkdfSha512 => DigestAlgorithm::Sha512,
        }
    }
}

/// AEAD.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Aead {
    /// AES-128-GCM.
    Aes128Gcm,
    /// AES-256-GCM.
    Aes256Gcm,
    /// ChaCha20-Poly1305.
    ChaCha20Poly1305,
}

impl Aead {
    /// IANA identifier.
    #[must_use]
    pub const fn id(self) -> u16 {
        match self {
            Self::Aes128Gcm => 0x0001,
            Self::Aes256Gcm => 0x0002,
            Self::ChaCha20Poly1305 => 0x0003,
        }
    }

    /// AEAD for identifier `id`, if supported.
    #[must_use]
    pub const fn from_id(id: u16) -> Option<Self> {
        match id {
            0x0001 => Some(Self::Aes128Gcm),
            0x0002 => Some(Self::Aes256Gcm),
            0x0003 => Some(Self::ChaCha20Poly1305),
            _ => None,
        }
    }

    /// Key size (`Nk`).
    #[must_use]
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }

    /// Tag size (`Nt`).
    pub const TAG_LEN: usize = 16;
}

/// Full HPKE suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Suite {
    /// KEM.
    pub kem: Kem,
    /// KDF.
    pub kdf: Kdf,
    /// AEAD.
    pub aead: Aead,
}

impl Suite {
    /// Suite identifier (`"HPKE" ‖ kem ‖ kdf ‖ aead`).
    fn suite_id(self) -> [u8; 10] {
        let [k0, k1] = self.kem.id().to_be_bytes();
        let [d0, d1] = self.kdf.id().to_be_bytes();
        let [a0, a1] = self.aead.id().to_be_bytes();
        [b'H', b'P', b'K', b'E', k0, k1, d0, d1, a0, a1]
    }
}

/// Label prefix (§4).
const VERSION_LABEL: &[u8] = b"HPKE-v1";

/// `LabeledExtract(salt, label, ikm)`.
fn labeled_extract(
    alg: DigestAlgorithm,
    suite_id: &[u8],
    salt: &[u8],
    label: &[u8],
    ikm: &[u8],
) -> Result<SecretBytes, Error> {
    let mut input =
        SecretBytes::zeroed(VERSION_LABEL.len() + suite_id.len() + label.len() + ikm.len());
    let buf = input.expose_secret_mut();
    let mut at = 0;
    for part in [VERSION_LABEL, suite_id, label, ikm] {
        if let Some(dst) = buf.get_mut(at..at + part.len()) {
            dst.copy_from_slice(part);
        }
        at += part.len();
    }
    let mut prk = SecretBytes::zeroed(alg.output_len());
    hkdf_extract(alg, salt, input.expose_secret(), prk.expose_secret_mut())?;
    Ok(prk)
}

/// `LabeledExpand(prk, label, info, len)`.
fn labeled_expand(
    alg: DigestAlgorithm,
    suite_id: &[u8],
    prk: &[u8],
    label: &[u8],
    info: &[u8],
    len: usize,
) -> Result<SecretBytes, Error> {
    let l = u16::try_from(len).map_err(|_| Error::InvalidLength)?;
    let mut labeled =
        Vec::with_capacity(2 + VERSION_LABEL.len() + suite_id.len() + label.len() + info.len());
    labeled.extend_from_slice(&l.to_be_bytes());
    labeled.extend_from_slice(VERSION_LABEL);
    labeled.extend_from_slice(suite_id);
    labeled.extend_from_slice(label);
    labeled.extend_from_slice(info);
    let mut out = SecretBytes::zeroed(len);
    hkdf_expand(alg, prk, &labeled, out.expose_secret_mut())?;
    Ok(out)
}

/// Recipient private key (or sender ephemeral key).
pub enum PrivateKey {
    /// X25519.
    X25519(X25519PrivateKey),
    /// P-256.
    P256(EcPrivateKey),
}

impl core::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("hpke::PrivateKey(redacted)")
    }
}

impl PrivateKey {
    /// New random key for `kem`.
    ///
    /// # Errors
    ///
    /// Random generator unavailable.
    pub fn generate(kem: Kem) -> Result<Self, Error> {
        Ok(match kem {
            Kem::X25519Sha256 => Self::X25519(X25519PrivateKey::generate()?),
            Kem::P256Sha256 => Self::P256(EcPrivateKey::generate(EcCurve::P256)?),
        })
    }

    /// Key from its serialized form (`SerializePrivateKey`, §7.1.2).
    ///
    /// # Errors
    ///
    /// Invalid size, P-256 scalar out of range.
    pub fn from_bytes(kem: Kem, sk: &[u8]) -> Result<Self, Error> {
        Ok(match kem {
            Kem::X25519Sha256 => {
                let k = <&[u8; 32]>::try_from(sk).map_err(|_| Error::InvalidLength)?;
                Self::X25519(X25519PrivateKey::from_bytes(k))
            }
            Kem::P256Sha256 => {
                if sk.len() != 32 {
                    return Err(Error::InvalidLength);
                }
                Self::P256(EcPrivateKey::from_bytes(EcCurve::P256, sk)?)
            }
        })
    }

    /// KEM of the key.
    #[must_use]
    pub const fn kem(&self) -> Kem {
        match self {
            Self::X25519(_) => Kem::X25519Sha256,
            Self::P256(_) => Kem::P256Sha256,
        }
    }

    /// Serialized form of the key (wiped on free).
    #[must_use]
    pub fn to_bytes(&self) -> SecretBytes {
        match self {
            Self::X25519(k) => SecretBytes::from_slice(k.to_bytes().expose_secret()),
            Self::P256(k) => k.d(),
        }
    }

    /// Serialized public key (`SerializePublicKey`).
    #[must_use]
    pub fn public_key(&self) -> Vec<u8> {
        match self {
            Self::X25519(k) => k.public_key().to_vec(),
            Self::P256(k) => k.public_key().to_sec1(false),
        }
    }

    /// `DH(sk, pk)` with serialized public key `pk`.
    fn dh(&self, pk: &[u8]) -> Result<SecretBytes, Error> {
        match self {
            Self::X25519(k) => {
                let p = <&[u8; 32]>::try_from(pk).map_err(|_| Error::InvalidLength)?;
                let s = k.diffie_hellman(p)?;
                Ok(SecretBytes::from_slice(s.expose_secret()))
            }
            Self::P256(k) => {
                if pk.len() != 65 {
                    return Err(Error::InvalidLength);
                }
                k.ecdh(&EcPublicKey::from_sec1(EcCurve::P256, pk)?)
            }
        }
    }
}

/// `ExtractAndExpand(dh, kem_context)` (§4.1).
fn extract_and_expand(kem: Kem, dh: &[u8], kem_context: &[u8]) -> Result<SecretBytes, Error> {
    let sid = kem.suite_id();
    let alg = DigestAlgorithm::Sha256;
    let prk = labeled_extract(alg, &sid, &[], b"eae_prk", dh)?;
    labeled_expand(
        alg,
        &sid,
        prk.expose_secret(),
        b"shared_secret",
        kem_context,
        32,
    )
}

/// `Encap(pkR)` with ephemeral key `eph`: `(shared_secret, enc)`.
fn encap(eph: &PrivateKey, pk_r: &[u8]) -> Result<(SecretBytes, Vec<u8>), Error> {
    let dh = eph.dh(pk_r)?;
    let enc = eph.public_key();
    let mut ctx = enc.clone();
    ctx.extend_from_slice(pk_r);
    Ok((
        extract_and_expand(eph.kem(), dh.expose_secret(), &ctx)?,
        enc,
    ))
}

/// `Decap(enc, skR)`.
fn decap(enc: &[u8], sk_r: &PrivateKey) -> Result<SecretBytes, Error> {
    if enc.len() != sk_r.kem().enc_len() {
        return Err(Error::InvalidLength);
    }
    let dh = sk_r.dh(enc)?;
    let mut ctx = enc.to_vec();
    ctx.extend_from_slice(&sk_r.public_key());
    extract_and_expand(sk_r.kem(), dh.expose_secret(), &ctx)
}

/// AEAD context.
enum AeadKey {
    /// AES-GCM.
    Gcm(Box<AesGcm>),
    /// ChaCha20-Poly1305.
    ChaCha(ChaCha20Poly1305),
}

/// Encryption (sender) or decryption (recipient) context set up by
/// [`setup_base_sender`] / [`setup_base_receiver`].
pub struct Context {
    /// AEAD key (wiped by `crypto-core`).
    key: AeadKey,
    /// Base nonce.
    base_nonce: SecretArray<12>,
    /// Sequence number.
    seq: u64,
}

impl core::fmt::Debug for Context {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("hpke::Context")
            .field("seq", &self.seq)
            .finish_non_exhaustive()
    }
}

impl Context {
    /// `base` mode key schedule (§5.1).
    fn key_schedule(suite: Suite, shared: &[u8], info: &[u8]) -> Result<Self, Error> {
        let sid = suite.suite_id();
        let alg = suite.kdf.digest();
        let psk_id_hash = labeled_extract(alg, &sid, &[], b"psk_id_hash", &[])?;
        let info_hash = labeled_extract(alg, &sid, &[], b"info_hash", info)?;
        let mut ksc = vec![0u8];
        ksc.extend_from_slice(psk_id_hash.expose_secret());
        ksc.extend_from_slice(info_hash.expose_secret());
        let secret = labeled_extract(alg, &sid, shared, b"secret", &[])?;
        let key = labeled_expand(
            alg,
            &sid,
            secret.expose_secret(),
            b"key",
            &ksc,
            suite.aead.key_len(),
        )?;
        let nonce = labeled_expand(alg, &sid, secret.expose_secret(), b"base_nonce", &ksc, 12)?;
        let mut base_nonce = SecretArray::<12>::zeroed();
        base_nonce
            .expose_secret_mut()
            .copy_from_slice(nonce.expose_secret());
        let key = match suite.aead {
            Aead::Aes128Gcm | Aead::Aes256Gcm => {
                AeadKey::Gcm(Box::new(AesGcm::new(Aes::new(key.expose_secret())?)))
            }
            Aead::ChaCha20Poly1305 => {
                let k =
                    <&[u8; 32]>::try_from(key.expose_secret()).map_err(|_| Error::InvalidLength)?;
                AeadKey::ChaCha(ChaCha20Poly1305::new(k))
            }
        };
        Ok(Self {
            key,
            base_nonce,
            seq: 0,
        })
    }

    /// Current nonce (`base_nonce ⊕ seq`).
    fn nonce(&self) -> Result<SecretArray<12>, Error> {
        if self.seq == u64::MAX {
            return Err(Error::InvalidParameter);
        }
        let mut n = self.base_nonce.duplicate();
        for (b, s) in n
            .expose_secret_mut()
            .iter_mut()
            .skip(4)
            .zip(self.seq.to_be_bytes())
        {
            *b ^= s;
        }
        Ok(n)
    }

    /// Encrypts `pt` with associated data `aad`: ciphertext ‖ tag.
    ///
    /// # Errors
    ///
    /// Sequence number exhausted, message too long.
    pub fn seal(&mut self, aad: &[u8], pt: &[u8]) -> Result<Vec<u8>, Error> {
        let nonce = self.nonce()?;
        let mut out = pt.to_vec();
        let tag = match &self.key {
            AeadKey::Gcm(g) => g.seal_in_place(nonce.expose_secret(), aad, &mut out)?,
            AeadKey::ChaCha(c) => c.seal_in_place(nonce.expose_secret(), aad, &mut out)?,
        };
        out.extend_from_slice(&tag);
        self.seq += 1;
        Ok(out)
    }

    /// Decrypts `ct` (ciphertext ‖ tag) with `aad`.
    ///
    /// # Errors
    ///
    /// [`Error::VerificationFailed`] if authentication fails (the sequence
    /// number is unchanged); input too short.
    pub fn open(&mut self, aad: &[u8], ct: &[u8]) -> Result<Vec<u8>, Error> {
        let n = ct
            .len()
            .checked_sub(Aead::TAG_LEN)
            .ok_or(Error::InvalidLength)?;
        let (body, tag) = ct.split_at(n);
        let nonce = self.nonce()?;
        let mut out = body.to_vec();
        match &self.key {
            AeadKey::Gcm(g) => g.open_in_place(nonce.expose_secret(), aad, &mut out, tag)?,
            AeadKey::ChaCha(c) => {
                let t = <&[u8; 16]>::try_from(tag).map_err(|_| Error::InvalidLength)?;
                c.open_in_place(nonce.expose_secret(), aad, &mut out, t)?;
            }
        }
        self.seq += 1;
        Ok(out)
    }
}

/// `SetupBaseS(pkR, info)`: encapsulated key `enc` and sending context.
///
/// # Errors
///
/// Invalid public key (size, off curve, all-zero X25519 output), random
/// generator unavailable.
pub fn setup_base_sender(
    suite: Suite,
    pk_r: &[u8],
    info: &[u8],
) -> Result<(Vec<u8>, Context), Error> {
    crate::selftest::gate(crate::selftest::Family::Hpke)?;
    // Bounded HPKE exception, ECH only (decisions.md §1.20).
    crate::policy::exception::grant(crate::policy::exception::Exception::HpkeForEch);
    let eph = PrivateKey::generate(suite.kem)?;
    setup_base_sender_with(suite, &eph, pk_r, info)
}

/// Like [`setup_base_sender`], with ephemeral key `eph` (test vectors and
/// self-test).
pub(crate) fn setup_base_sender_with(
    suite: Suite,
    eph: &PrivateKey,
    pk_r: &[u8],
    info: &[u8],
) -> Result<(Vec<u8>, Context), Error> {
    if eph.kem() != suite.kem || pk_r.len() != suite.kem.enc_len() {
        return Err(Error::InvalidLength);
    }
    let (shared, enc) = encap(eph, pk_r)?;
    Ok((
        enc,
        Context::key_schedule(suite, shared.expose_secret(), info)?,
    ))
}

/// `SetupBaseR(enc, skR, info)`: receiving context.
///
/// # Errors
///
/// Invalid encapsulated key, private key of another KEM.
pub fn setup_base_receiver(
    suite: Suite,
    enc: &[u8],
    sk_r: &PrivateKey,
    info: &[u8],
) -> Result<Context, Error> {
    crate::selftest::gate(crate::selftest::Family::Hpke)?;
    crate::policy::exception::grant(crate::policy::exception::Exception::HpkeForEch);
    if sk_r.kem() != suite.kem {
        return Err(Error::InvalidParameter);
    }
    let shared = decap(enc, sk_r)?;
    Context::key_schedule(suite, shared.expose_secret(), info)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    const INFO: &str = "4f6465206f6e2061204772656369616e2055726e";
    const PT: &str = "4265617574792069732074727574682c20747275746820626561757479";

    struct Vector {
        suite: Suite,
        sk_e: &'static str,
        sk_r: &'static str,
        pk_r: &'static str,
        enc: &'static str,
        shared: &'static str,
        ct: [&'static str; 2],
    }

    fn check(v: &Vector) {
        let eph = PrivateKey::from_bytes(v.suite.kem, &h(v.sk_e)).unwrap();
        let sk_r = PrivateKey::from_bytes(v.suite.kem, &h(v.sk_r)).unwrap();
        assert_eq!(sk_r.public_key(), h(v.pk_r));
        let (shared, enc) = encap(&eph, &h(v.pk_r)).unwrap();
        assert_eq!(enc, h(v.enc));
        assert_eq!(shared.expose_secret(), h(v.shared));
        let (_, mut s) = setup_base_sender_with(v.suite, &eph, &h(v.pk_r), &h(INFO)).unwrap();
        let mut r = setup_base_receiver(v.suite, &enc, &sk_r, &h(INFO)).unwrap();
        for (i, ct) in v.ct.iter().enumerate() {
            let aad = format!("Count-{i}");
            let c = s.seal(aad.as_bytes(), &h(PT)).unwrap();
            assert_eq!(c, h(ct), "ciphertext {i}");
            // Tampering: refused, sequence unchanged.
            let mut bad = c.clone();
            bad[0] ^= 1;
            assert!(r.open(aad.as_bytes(), &bad).is_err());
            assert_eq!(r.open(aad.as_bytes(), &c).unwrap(), h(PT));
        }
    }

    #[test]
    fn rfc9180_a1_x25519_aes128gcm() {
        check(&Vector {
            suite: Suite {
                kem: Kem::X25519Sha256,
                kdf: Kdf::HkdfSha256,
                aead: Aead::Aes128Gcm,
            },
            sk_e: "52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736",
            sk_r: "4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8",
            pk_r: "3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d",
            enc: "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431",
            shared: "fe0e18c9f024ce43799ae393c7e8fe8fce9d218875e8227b0187c04e7d2ea1fc",
            ct: [
                "f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a",
                "af2d7e9ac9ae7e270f46ba1f975be53c09f8d875bdc8535458c2494e8a6eab251c03d0c22a56b8ca42c2063b84",
            ],
        });
    }

    #[test]
    fn rfc9180_a2_x25519_chacha20poly1305() {
        check(&Vector {
            suite: Suite {
                kem: Kem::X25519Sha256,
                kdf: Kdf::HkdfSha256,
                aead: Aead::ChaCha20Poly1305,
            },
            sk_e: "f4ec9b33b792c372c1d2c2063507b684ef925b8c75a42dbcbf57d63ccd381600",
            sk_r: "8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb",
            pk_r: "4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a",
            enc: "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a",
            shared: "0bbe78490412b4bbea4812666f7916932b828bba79942424abb65244930d69a7",
            ct: [
                "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28",
                "6b53c051e4199c518de79594e1c4ab18b96f081549d45ce015be002090bb119e85285337cc95ba5f59992dc98c",
            ],
        });
    }

    #[test]
    fn rfc9180_a3_p256_aes128gcm() {
        check(&Vector {
            suite: Suite {
                kem: Kem::P256Sha256,
                kdf: Kdf::HkdfSha256,
                aead: Aead::Aes128Gcm,
            },
            sk_e: "4995788ef4b9d6132b249ce59a77281493eb39af373d236a1fe415cb0c2d7beb",
            sk_r: "f3ce7fdae57e1a310d87f1ebbde6f328be0a99cdbcadf4d6589cf29de4b8ffd2",
            pk_r: "04fe8c19ce0905191ebc298a9245792531f26f0cece2460639e8bc39cb7f706a826a779b4cf969b8a0e539c7f62fb3d30ad6aa8f80e30f1d128aafd68a2ce72ea0",
            enc: "04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325ac98536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18c4",
            shared: "c0d26aeab536609a572b07695d933b589dcf363ff9d93c93adea537aeabb8cb8",
            ct: [
                "5ad590bb8baa577f8619db35a36311226a896e7342a6d836d8b7bcd2f20b6c7f9076ac232e3ab2523f39513434",
                "fa6f037b47fc21826b610172ca9637e82d6e5801eb31cbd3748271affd4ecb06646e0329cbdf3c3cd655b28e82",
            ],
        });
    }

    #[test]
    fn round_trip_and_refusals() {
        for kem in [Kem::X25519Sha256, Kem::P256Sha256] {
            for (kdf, aead) in [
                (Kdf::HkdfSha384, Aead::Aes256Gcm),
                (Kdf::HkdfSha512, Aead::ChaCha20Poly1305),
            ] {
                let suite = Suite { kem, kdf, aead };
                let sk = PrivateKey::generate(kem).unwrap();
                let (enc, mut s) = setup_base_sender(suite, &sk.public_key(), b"info").unwrap();
                let mut r = setup_base_receiver(suite, &enc, &sk, b"info").unwrap();
                let c = s.seal(b"aad", b"message").unwrap();
                assert_eq!(r.open(b"aad", &c).unwrap(), b"message");
                // Different info: different key.
                let mut r2 = setup_base_receiver(suite, &enc, &sk, b"autre").unwrap();
                let c2 = s.seal(b"aad", b"x").unwrap();
                assert!(r2.open(b"aad", &c2).is_err());
                // Truncated encapsulated key, wrong KEM.
                assert!(setup_base_receiver(suite, &enc[1..], &sk, b"info").is_err());
            }
        }
        let x = PrivateKey::generate(Kem::X25519Sha256).unwrap();
        let p256 = Suite {
            kem: Kem::P256Sha256,
            kdf: Kdf::HkdfSha256,
            aead: Aead::Aes128Gcm,
        };
        assert!(setup_base_receiver(p256, &[4u8; 65], &x, b"").is_err());
        // Off-curve P-256 point.
        let sk = PrivateKey::generate(Kem::P256Sha256).unwrap();
        let mut bad = sk.public_key();
        bad[40] ^= 1;
        assert!(setup_base_sender(p256, &bad, b"").is_err());
        assert_eq!(Kem::from_id(0x0020), Some(Kem::X25519Sha256));
        assert_eq!(Aead::from_id(0xffff), None);
    }
}
