//! Handshake transcript digest (RFC 8446 §4.4.1).
//!
//! As long as the suite is not chosen (client before `ServerHello`), the
//! messages are kept as they are in a bounded buffer; as soon as the
//! hash function is known, they are hashed on the fly. After
//! a `HelloRetryRequest`, the first `ClientHello` is replaced by the
//! synthetic `message_hash` message.
//!
//! Validation: RFC 8448 intermediate digests
//! (`tests/rfc8448.rs`); tests of this module.

use crate::Error;
use crypto_core::digest::{DigestAlgorithm, Hasher, MAX_OUTPUT_LEN};

/// Synthetic `message_hash` message type (RFC 8446 §4.4.1).
const MESSAGE_HASH: u8 = 254;

/// Maximum size of the messages kept before the suite is chosen:
/// two `ClientHello`s and one `HelloRetryRequest`, each bounded at 64 KiB.
const MAX_BUFFERED: usize = 3 << 16;

/// Digest value (variable size, at most 64 bytes).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HashValue {
    /// Bytes; only the first `len` are significant.
    buf: [u8; MAX_OUTPUT_LEN],
    /// Useful length.
    len: usize,
}

impl HashValue {
    /// `alg` digest of `data`.
    ///
    /// # Errors
    ///
    /// `crypto-core` error (unsuitable algorithm).
    pub fn of(alg: DigestAlgorithm, data: &[u8]) -> Result<Self, Error> {
        let mut h = Hasher::new(alg);
        h.update(data);
        Self::finish(h)
    }

    /// Finalises `h`.
    fn finish(h: Hasher) -> Result<Self, Error> {
        let mut buf = [0u8; MAX_OUTPUT_LEN];
        let len = h.finalize_into(&mut buf)?;
        Ok(Self { buf, len })
    }

    /// Digest bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or(&[])
    }
}

impl AsRef<[u8]> for HashValue {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl core::fmt::Debug for HashValue {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for b in self.as_slice() {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

/// Transcript state.
#[derive(Debug, Clone)]
enum State {
    /// Hash function still unknown: messages kept.
    Buffer(Vec<u8>),
    /// Hashing in progress.
    Hash(Box<Hasher>),
}

/// Handshake transcript.
#[derive(Debug, Clone)]
pub struct Transcript {
    /// Current state.
    state: State,
}

impl Default for Transcript {
    fn default() -> Self {
        Self::new()
    }
}

impl Transcript {
    /// Empty transcript, hash function still unknown.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: State::Buffer(Vec::new()),
        }
    }

    /// Empty transcript hashed with `alg` (server, which chooses the suite
    /// before answering).
    #[must_use]
    pub fn with_hash(alg: DigestAlgorithm) -> Self {
        Self {
            state: State::Hash(Box::new(Hasher::new(alg))),
        }
    }

    /// Adds a complete handshake message (header included).
    ///
    /// # Errors
    ///
    /// `internal_error` if the pending buffer exceeds its bound.
    pub fn add(&mut self, msg: &[u8]) -> Result<(), Error> {
        match &mut self.state {
            State::Buffer(b) => {
                if b.len() + msg.len() > MAX_BUFFERED {
                    return Err(Error::internal("pending transcript too long"));
                }
                b.extend_from_slice(msg);
            }
            State::Hash(h) => h.update(msg),
        }
        Ok(())
    }

    /// Fixes the hash function and hashes the pending messages. No
    /// effect if `alg` is already the current function.
    ///
    /// # Errors
    ///
    /// `internal_error` if another function is already in use.
    pub fn start_hash(&mut self, alg: DigestAlgorithm) -> Result<(), Error> {
        match &self.state {
            State::Buffer(b) => {
                let mut h = Hasher::new(alg);
                h.update(b);
                self.state = State::Hash(Box::new(h));
                Ok(())
            }
            State::Hash(h) if h.algorithm() == alg => Ok(()),
            State::Hash(_) => Err(Error::internal("hash function already fixed")),
        }
    }

    /// Pending messages (hash function not fixed yet): the TLS 1.2
    /// client's `ClientHello`, which it must keep in plaintext
    /// for a possible `CertificateVerify`.
    #[must_use]
    pub fn buffered(&self) -> Option<&[u8]> {
        match &self.state {
            State::Buffer(b) => Some(b),
            State::Hash(_) => None,
        }
    }

    /// Current hash function, if it is fixed.
    #[must_use]
    pub fn algorithm(&self) -> Option<DigestAlgorithm> {
        match &self.state {
            State::Buffer(_) => None,
            State::Hash(h) => Some(h.algorithm()),
        }
    }

    /// Digest of the messages added so far.
    ///
    /// # Errors
    ///
    /// `internal_error` if the hash function is not fixed.
    pub fn current_hash(&self) -> Result<HashValue, Error> {
        match &self.state {
            State::Buffer(_) => Err(Error::internal("hash function not fixed")),
            State::Hash(h) => HashValue::finish((**h).clone()),
        }
    }

    /// Digest of the messages added followed by `extra` (for example a
    /// truncated `ClientHello` for PSK binders), without modifying the
    /// transcript. Also works while pending, with `alg`.
    ///
    /// # Errors
    ///
    /// `internal_error` if `alg` differs from the current function.
    pub fn hash_with(&self, alg: DigestAlgorithm, extra: &[u8]) -> Result<HashValue, Error> {
        let mut h = match &self.state {
            State::Buffer(b) => {
                let mut h = Hasher::new(alg);
                h.update(b);
                h
            }
            State::Hash(h) if h.algorithm() == alg => (**h).clone(),
            State::Hash(_) => return Err(Error::internal("different hash function")),
        };
        h.update(extra);
        HashValue::finish(h)
    }

    /// Replaces the content (the first `ClientHello`) with the synthetic
    /// `message_hash` message (response to a `HelloRetryRequest`).
    ///
    /// # Errors
    ///
    /// `internal_error` if the hash function is not fixed.
    pub fn rollup_for_hello_retry(&mut self) -> Result<(), Error> {
        let digest = self.current_hash()?;
        let alg = self
            .algorithm()
            .ok_or(Error::internal("hash function not fixed"))?;
        let len = u8::try_from(digest.as_slice().len())
            .map_err(|_| Error::internal("digest too long"))?;
        let mut h = Hasher::new(alg);
        h.update(&[MESSAGE_HASH, 0, 0, len]);
        h.update(digest.as_slice());
        self.state = State::Hash(Box::new(h));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buffer_then_hash_equals_direct_hash() {
        let mut t = Transcript::new();
        t.add(b"hello ").unwrap();
        assert!(t.current_hash().is_err());
        let early = t.hash_with(DigestAlgorithm::Sha256, b"world").unwrap();
        t.start_hash(DigestAlgorithm::Sha256).unwrap();
        t.add(b"world").unwrap();
        let h = t.current_hash().unwrap();
        assert_eq!(
            h,
            HashValue::of(DigestAlgorithm::Sha256, b"hello world").unwrap()
        );
        assert_eq!(h, early);
        assert!(t.start_hash(DigestAlgorithm::Sha384).is_err());
        t.start_hash(DigestAlgorithm::Sha256).unwrap();
    }

    #[test]
    fn hello_retry_rollup() {
        let mut t = Transcript::with_hash(DigestAlgorithm::Sha256);
        t.add(b"CH1").unwrap();
        t.rollup_for_hello_retry().unwrap();
        let ch1 = HashValue::of(DigestAlgorithm::Sha256, b"CH1").unwrap();
        let mut expected = vec![254, 0, 0, 32];
        expected.extend_from_slice(ch1.as_slice());
        assert_eq!(
            t.current_hash().unwrap(),
            HashValue::of(DigestAlgorithm::Sha256, &expected).unwrap()
        );
    }

    #[test]
    fn buffer_is_bounded() {
        let mut t = Transcript::new();
        t.add(&vec![0; MAX_BUFFERED]).unwrap();
        assert!(t.add(&[0]).is_err());
    }
}
