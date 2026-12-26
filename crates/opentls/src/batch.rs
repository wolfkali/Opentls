//! Batch API (decisions.md §1.38, `docs/specs/opentls-api.md` §3.10): many
//! **independent** messages in one call, for servers that handle many
//! sessions at once.
//!
//! - [`seal_many`] / [`open_many`]: AEAD sealing and opening of a list of
//!   [`SealRequest`] / [`OpenRequest`], each with its own [`AeadKey`]
//!   (AES-128-GCM, AES-256-GCM or ChaCha20-Poly1305, freely mixed), nonce,
//!   associated data and buffer, encrypted or decrypted in place. Every
//!   request has its own result: a forged or malformed request fails alone,
//!   its buffer keeps the ciphertext, and the others are unaffected.
//! - [`hash_many`]: one digest per message ([`HashAlgorithm`]).
//!
//! Results are byte-identical to one-by-one processing; the core
//! (`crypto_core::batch`) spreads messages over SIMD lanes (ChaCha20 blocks
//! 16 or 8 messages wide, Poly1305 8 messages wide, AES rounds of 8 keys
//! interleaved, SHA-2 / SHA-3 multi-buffer) and falls back to one-by-one
//! processing below the measured break-even. Unlike the five blocks of
//! §6, this is a low-level API: the caller chooses algorithms and nonces
//! (never reuse a nonce with one key).
//!
//! Validation: this module's tests (batch versus single, mixed algorithms,
//! failures); `crypto-core` `tests/batch.rs` (random differential tests).

use crate::error::{Error, ErrorKind, Result};
use crypto_core::aead::{AesGcm, ChaCha20Poly1305};
use crypto_core::cipher::Aes;
use crypto_core::digest::DigestAlgorithm;

/// Nonce size of every [`AeadAlgorithm`], in bytes.
pub const NONCE_LEN: usize = 12;
/// Tag size of every [`AeadAlgorithm`], in bytes.
pub const TAG_LEN: usize = 16;

/// AEAD algorithm of an [`AeadKey`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AeadAlgorithm {
    /// AES-128-GCM (16-byte key).
    Aes128Gcm,
    /// AES-256-GCM (32-byte key).
    Aes256Gcm,
    /// ChaCha20-Poly1305 (RFC 8439, 32-byte key).
    ChaCha20Poly1305,
}

impl AeadAlgorithm {
    /// Key size in bytes.
    #[must_use]
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }
}

/// Keyed AEAD context (round keys and GHASH powers precomputed once),
/// reusable across batches; wiped on drop.
pub struct AeadKey {
    /// Algorithm.
    alg: AeadAlgorithm,
    /// Core context.
    inner: Inner,
}

/// Core context of an [`AeadKey`].
enum Inner {
    /// AES-GCM.
    Gcm(Box<AesGcm>),
    /// ChaCha20-Poly1305.
    ChaCha(ChaCha20Poly1305),
}

impl core::fmt::Debug for AeadKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AeadKey")
            .field("algorithm", &self.alg)
            .finish_non_exhaustive()
    }
}

impl AeadKey {
    /// Keys `alg` with `key` ([`AeadAlgorithm::key_len`] bytes).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] for a key of the wrong size.
    pub fn new(alg: AeadAlgorithm, key: &[u8]) -> Result<Self> {
        if key.len() != alg.key_len() {
            return Err(Error::new(ErrorKind::InvalidInput, "wrong AEAD key size"));
        }
        let inner = match alg {
            AeadAlgorithm::Aes128Gcm | AeadAlgorithm::Aes256Gcm => {
                Inner::Gcm(Box::new(AesGcm::new(Aes::new(key).map_err(core_error)?)))
            }
            AeadAlgorithm::ChaCha20Poly1305 => {
                let k: &[u8; 32] = key
                    .try_into()
                    .map_err(|_| Error::new(ErrorKind::InvalidInput, "wrong AEAD key size"))?;
                Inner::ChaCha(ChaCha20Poly1305::new(k))
            }
        };
        Ok(Self { alg, inner })
    }

    /// Algorithm of this key.
    #[must_use]
    pub fn algorithm(&self) -> AeadAlgorithm {
        self.alg
    }
}

/// One message to seal: `buf` (plaintext) is replaced by the ciphertext.
pub struct SealRequest<'a> {
    /// Key of this message (several requests may share one).
    pub key: &'a AeadKey,
    /// Nonce, unique per message for a given key.
    pub nonce: &'a [u8; NONCE_LEN],
    /// Associated data (authenticated, not encrypted).
    pub aad: &'a [u8],
    /// Plaintext, encrypted in place.
    pub buf: &'a mut [u8],
}

/// One message to open: `buf` (ciphertext) is replaced by the plaintext
/// only if `tag` is valid.
pub struct OpenRequest<'a> {
    /// Key of this message (several requests may share one).
    pub key: &'a AeadKey,
    /// Nonce used at sealing.
    pub nonce: &'a [u8; NONCE_LEN],
    /// Associated data.
    pub aad: &'a [u8],
    /// Ciphertext, decrypted in place once the tag is verified.
    pub buf: &'a mut [u8],
    /// Received tag.
    pub tag: &'a [u8; TAG_LEN],
}

impl core::fmt::Debug for SealRequest<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SealRequest")
            .field("key", self.key)
            .field("aad_len", &self.aad.len())
            .field("len", &self.buf.len())
            .finish_non_exhaustive()
    }
}

impl core::fmt::Debug for OpenRequest<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OpenRequest")
            .field("key", self.key)
            .field("aad_len", &self.aad.len())
            .field("len", &self.buf.len())
            .finish_non_exhaustive()
    }
}

/// Translates a core error of one item.
fn core_error(e: crypto_core::Error) -> Error {
    match e {
        crypto_core::Error::VerificationFailed => {
            Error::new(ErrorKind::Decryption, "decryption failed")
        }
        crypto_core::Error::InvalidLength => Error::new(ErrorKind::InvalidInput, e.to_string()),
        crypto_core::Error::Prohibited { .. } => Error::new(ErrorKind::Prohibited, e.to_string()),
        _ => Error::new(ErrorKind::Crypto, e.to_string()),
    }
}

/// Seals every request; returns one result per request, in order: the
/// 16-byte tag, or that request's error. Same ciphertexts and tags as
/// sealing the messages one by one.
///
/// # Errors (per request)
///
/// [`ErrorKind::InvalidInput`] for a message over the algorithm's length
/// limit (its buffer is left untouched); [`ErrorKind::Crypto`] if the
/// self-tests of the AEAD primitives failed.
pub fn seal_many(requests: &mut [SealRequest<'_>]) -> Vec<Result<[u8; TAG_LEN]>> {
    let n = requests.len();
    let mut gcm_idx = Vec::new();
    let mut gcm = Vec::new();
    let mut cc_idx = Vec::new();
    let mut cc = Vec::new();
    for (i, r) in requests.iter_mut().enumerate() {
        match &r.key.inner {
            Inner::Gcm(k) => {
                gcm_idx.push(i);
                gcm.push(crypto_core::batch::SealItem {
                    key: &**k,
                    nonce: r.nonce,
                    aad: r.aad,
                    buf: &mut *r.buf,
                });
            }
            Inner::ChaCha(k) => {
                cc_idx.push(i);
                cc.push(crypto_core::batch::SealItem {
                    key: k,
                    nonce: r.nonce,
                    aad: r.aad,
                    buf: &mut *r.buf,
                });
            }
        }
    }
    let mut out: Vec<Option<Result<[u8; TAG_LEN]>>> = (0..n).map(|_| None).collect();
    let gcm_res = crypto_core::batch::aes_gcm_seal_many(&mut gcm);
    let cc_res = crypto_core::batch::chacha20poly1305_seal_many(&mut cc);
    for (i, r) in gcm_idx
        .into_iter()
        .zip(gcm_res)
        .chain(cc_idx.into_iter().zip(cc_res))
    {
        if let Some(o) = out.get_mut(i) {
            *o = Some(r.map_err(core_error));
        }
    }
    out.into_iter()
        .map(|o| o.unwrap_or_else(|| Err(Error::new(ErrorKind::Crypto, "batch item lost"))))
        .collect()
}

/// Verifies and opens every request; returns one result per request, in
/// order. Each tag is compared in constant time before its buffer is
/// decrypted; a request whose tag is wrong keeps its ciphertext and fails
/// alone. Same plaintexts and verdicts as opening one by one.
///
/// # Errors (per request)
///
/// [`ErrorKind::Decryption`] for a wrong tag (wrong key, nonce, AAD or
/// altered data: one message for every cause); [`ErrorKind::InvalidInput`]
/// for a message over the length limit; [`ErrorKind::Crypto`] if the
/// self-tests of the AEAD primitives failed.
pub fn open_many(requests: &mut [OpenRequest<'_>]) -> Vec<Result<()>> {
    let n = requests.len();
    let mut gcm_idx = Vec::new();
    let mut gcm = Vec::new();
    let mut cc_idx = Vec::new();
    let mut cc = Vec::new();
    for (i, r) in requests.iter_mut().enumerate() {
        match &r.key.inner {
            Inner::Gcm(k) => {
                gcm_idx.push(i);
                gcm.push(crypto_core::batch::OpenItem {
                    key: &**k,
                    nonce: r.nonce,
                    aad: r.aad,
                    buf: &mut *r.buf,
                    tag: r.tag,
                });
            }
            Inner::ChaCha(k) => {
                cc_idx.push(i);
                cc.push(crypto_core::batch::OpenItem {
                    key: k,
                    nonce: r.nonce,
                    aad: r.aad,
                    buf: &mut *r.buf,
                    tag: r.tag,
                });
            }
        }
    }
    let mut out: Vec<Option<Result<()>>> = (0..n).map(|_| None).collect();
    let gcm_res = crypto_core::batch::aes_gcm_open_many(&mut gcm);
    let cc_res = crypto_core::batch::chacha20poly1305_open_many(&mut cc);
    for (i, r) in gcm_idx
        .into_iter()
        .zip(gcm_res)
        .chain(cc_idx.into_iter().zip(cc_res))
    {
        if let Some(o) = out.get_mut(i) {
            *o = Some(r.map_err(core_error));
        }
    }
    out.into_iter()
        .map(|o| o.unwrap_or_else(|| Err(Error::new(ErrorKind::Crypto, "batch item lost"))))
        .collect()
}

/// Hash function of [`hash_many`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HashAlgorithm {
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
    /// SHA3-256.
    Sha3_256,
    /// SHA3-384.
    Sha3_384,
    /// SHA3-512.
    Sha3_512,
    /// SHAKE128 (extendable output).
    Shake128,
    /// SHAKE256 (extendable output).
    Shake256,
}

impl HashAlgorithm {
    /// Digest size in bytes; `None` for an extendable-output function,
    /// whose length the caller chooses.
    #[must_use]
    pub const fn output_len(self) -> Option<usize> {
        match self {
            Self::Sha256 | Self::Sha3_256 => Some(32),
            Self::Sha384 | Self::Sha3_384 => Some(48),
            Self::Sha512 | Self::Sha3_512 => Some(64),
            Self::Shake128 | Self::Shake256 => None,
        }
    }

    /// Core identifier.
    fn core(self) -> DigestAlgorithm {
        match self {
            Self::Sha256 => DigestAlgorithm::Sha256,
            Self::Sha384 => DigestAlgorithm::Sha384,
            Self::Sha512 => DigestAlgorithm::Sha512,
            Self::Sha3_256 => DigestAlgorithm::Sha3_256,
            Self::Sha3_384 => DigestAlgorithm::Sha3_384,
            Self::Sha3_512 => DigestAlgorithm::Sha3_512,
            Self::Shake128 => DigestAlgorithm::Shake128,
            Self::Shake256 => DigestAlgorithm::Shake256,
        }
    }
}

/// Hashes every message; digest `i` is `out[i·len .. (i+1)·len]` of the
/// returned vector, with `len` = `output_len` (which must be
/// [`HashAlgorithm::output_len`] for a fixed-length hash; any length for
/// SHAKE). Same bytes as hashing the messages one by one.
///
/// # Errors
///
/// [`ErrorKind::InvalidInput`] if `output_len` does not suit the algorithm
/// or the total output size overflows.
pub fn hash_many(alg: HashAlgorithm, messages: &[&[u8]], output_len: usize) -> Result<Vec<u8>> {
    if alg.output_len().is_some_and(|n| n != output_len) {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "output length does not match the hash",
        ));
    }
    let total = messages
        .len()
        .checked_mul(output_len)
        .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "output too large"))?;
    let mut out = vec![0u8; total];
    crypto_core::batch::hash_many(alg.core(), messages, output_len, &mut out)
        .map_err(core_error)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    #[test]
    fn mixed_batch_round_trip_and_failures() {
        let keys = [
            AeadKey::new(AeadAlgorithm::Aes128Gcm, &[1; 16]).unwrap(),
            AeadKey::new(AeadAlgorithm::Aes256Gcm, &[2; 32]).unwrap(),
            AeadKey::new(AeadAlgorithm::ChaCha20Poly1305, &[3; 32]).unwrap(),
        ];
        let n = 21;
        let nonces: Vec<[u8; 12]> = (0..n).map(|i| [i as u8; 12]).collect();
        let pts: Vec<Vec<u8>> = (0..n).map(|i| vec![i as u8; i * 37]).collect();
        let mut bufs = pts.clone();
        let mut reqs: Vec<SealRequest<'_>> = bufs
            .iter_mut()
            .enumerate()
            .map(|(i, b)| SealRequest {
                key: &keys[i % 3],
                nonce: &nonces[i],
                aad: b"hdr",
                buf: b,
            })
            .collect();
        let tags: Vec<[u8; 16]> = seal_many(&mut reqs)
            .into_iter()
            .map(|t| t.unwrap())
            .collect();
        drop(reqs);
        // One-by-one sealing gives the same bytes.
        for i in 0..n {
            let mut b = pts[i].clone();
            let mut one = [SealRequest {
                key: &keys[i % 3],
                nonce: &nonces[i],
                aad: b"hdr",
                buf: &mut b,
            }];
            let t = seal_many(&mut one).pop().unwrap().unwrap();
            assert_eq!(t, tags[i]);
            assert_eq!(b, bufs[i]);
        }
        let mut bad_tags = tags.clone();
        bad_tags[4][0] ^= 1;
        bad_tags[11][15] ^= 1;
        let before = bufs.clone();
        let mut reqs: Vec<OpenRequest<'_>> = bufs
            .iter_mut()
            .enumerate()
            .map(|(i, b)| OpenRequest {
                key: &keys[i % 3],
                nonce: &nonces[i],
                aad: b"hdr",
                buf: b,
                tag: &bad_tags[i],
            })
            .collect();
        let res = open_many(&mut reqs);
        drop(reqs);
        for i in 0..n {
            if i == 4 || i == 11 {
                assert_eq!(res[i].as_ref().unwrap_err().kind(), ErrorKind::Decryption);
                assert_eq!(bufs[i], before[i]);
            } else {
                assert!(res[i].is_ok());
                assert_eq!(bufs[i], pts[i]);
            }
        }
    }

    #[test]
    fn key_and_hash_errors() {
        assert_eq!(
            AeadKey::new(AeadAlgorithm::Aes256Gcm, &[0; 16])
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
        let msgs: [&[u8]; 3] = [b"", b"abc", &[7; 300]];
        assert_eq!(
            hash_many(HashAlgorithm::Sha256, &msgs, 31)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
        let d = hash_many(HashAlgorithm::Sha256, &msgs, 32).unwrap();
        let mut one = [0u8; 32];
        crypto_core::digest::hash(DigestAlgorithm::Sha256, b"abc", &mut one).unwrap();
        assert_eq!(&d[32..64], &one);
        let x = hash_many(HashAlgorithm::Shake256, &msgs, 100).unwrap();
        assert_eq!(x.len(), 300);
    }
}
