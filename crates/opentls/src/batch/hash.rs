//! Batch hashing (decisions.md §1.38, `docs/specs/opentls-api.md` §3.11):
//! [`hash_many`], one digest per message ([`HashAlgorithm`]), SHA-2 / SHA-3
//! multi-buffer in the core (`crypto_core::batch::hash_many`), same bytes as
//! hashing the messages one by one.

use super::aead::core_error;
use crate::error::{Error, ErrorKind, Result};
use crypto_core::digest::DigestAlgorithm;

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
    fn hash_errors_and_values() {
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
