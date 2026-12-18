//! HMAC (RFC 2104 / FIPS 198-1) over SHA-2 and SHA-3 (active set,
//! `docs/specs/socle-actif.md` §4).
//!
//! **HMAC-SHA1 is impossible** (`docs/specs/decisions.md` §1.11): SHA-1 is
//! neither a [`DigestAlgorithm`] nor a [`Digest`] (access reserved to
//! [`crate::sha1_id`]). Moreover, [`Hmac`] only accepts types of the sealed
//! trait [`MacDigest`].
//!
//! The context is **pre-keyed**: the key is processed once (two hash states
//! already fed with `ipad` and `opad`). To authenticate many messages with
//! the same key, clone the context (as HKDF and PBKDF2 do).
//!
//! Implementation choice (§1.7): RFC 2104 with precomputed `ipad`/`opad`
//! states (like OpenSSL/BoringSSL); constant-time verification.
//!
//! Tests: `tests/mac_kdf.rs` (`hmac_rfc4231_case1`, `hmac_matches_openssl`,
//! `hmac_verify_and_static_dynamic_agree`, `hmac_algorithms`); constant
//! time: `examples/ct_audit` (section `hmac`).

use core::fmt;

use crate::Error;
use crate::ct;
use crate::digest::{
    Digest, DigestAlgorithm, Hasher, MAX_BLOCK_LEN, MAX_OUTPUT_LEN, Sha3_256, Sha3_384, Sha3_512,
    Sha256, Sha384, Sha512, hash,
};

/// Sealing module for [`MacDigest`].
mod sealed {
    /// Prevents any implementation outside the crate.
    pub trait Sealed {}
}

/// Hash functions allowed for HMAC (**sealed** trait): SHA-256, SHA-384,
/// SHA-512, SHA3-256, SHA3-384, SHA3-512. SHA-1 is excluded (§1.11).
pub trait MacDigest: Digest + sealed::Sealed {}

/// Declares the functions allowed for HMAC.
macro_rules! mac_digests {
    ($($t:ty),+) => {
        $(impl sealed::Sealed for $t {}
        impl MacDigest for $t {})+
    };
}
mac_digests!(Sha256, Sha384, Sha512, Sha3_256, Sha3_384, Sha3_512);
use crate::secret::Wiped;
use crate::sys::zeroize;

/// `K ⊕ ipad` and `K ⊕ opad` blocks, wiped on free.
struct Pads {
    /// `K ⊕ ipad` (secret).
    ipad: [u8; MAX_BLOCK_LEN],
    /// `K ⊕ opad` (secret).
    opad: [u8; MAX_BLOCK_LEN],
    /// Block size of the hash function.
    len: usize,
}

impl Pads {
    /// Prepared key (hashed if longer than the block), `ipad`/`opad` computed
    /// and wiped on `Drop` (RFC 2104 §2).
    fn new(alg: DigestAlgorithm, key: &[u8]) -> Self {
        let len = alg.block_len();
        let mut k = Wiped::new([0u8; MAX_BLOCK_LEN]);
        if key.len() > len {
            // Key longer than a block: K = H(key). The output always fits in `k`
            // (MAX_OUTPUT_LEN <= MAX_BLOCK_LEN).
            let _ = hash(alg, key, &mut k);
        } else {
            crate::util::copy_at(&mut k, 0, key);
        }
        let mut pads = Self {
            ipad: [0x36; MAX_BLOCK_LEN],
            opad: [0x5c; MAX_BLOCK_LEN],
            len,
        };
        for ((i, o), kb) in pads.ipad.iter_mut().zip(pads.opad.iter_mut()).zip(k.iter()) {
            *i ^= kb;
            *o ^= kb;
        }
        pads
    }

    /// Block `K ⊕ ipad`.
    fn ipad(&self) -> &[u8] {
        self.ipad.get(..self.len).unwrap_or(&[])
    }

    /// Block `K ⊕ opad`.
    fn opad(&self) -> &[u8] {
        self.opad.get(..self.len).unwrap_or(&[])
    }
}

impl Drop for Pads {
    fn drop(&mut self) {
        zeroize(&mut self.ipad);
        zeroize(&mut self.opad);
    }
}

/// Statically typed HMAC, parameterized by hash function `D`.
pub struct Hmac<D: MacDigest> {
    /// Inner hash.
    inner: D,
    /// Outer hash.
    outer: D,
}

impl<D: MacDigest> Hmac<D> {
    /// Explicit copy of the keyed state (no implicit `Clone` on
    /// key-dependent states, decisions.md §1.1): e.g. to reuse a keyed
    /// context for several messages.
    #[must_use]
    pub fn duplicate(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            outer: self.outer.clone(),
        }
    }

    /// Creates an HMAC context for `key` (any length accepted).
    #[must_use]
    pub fn new(key: &[u8]) -> Self {
        let pads = Pads::new(D::ALGORITHM, key);
        let mut inner = D::default();
        let mut outer = D::default();
        inner.update(pads.ipad());
        outer.update(pads.opad());
        Self { inner, outer }
    }

    /// Feeds data.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// Finishes and returns the tag.
    #[must_use]
    pub fn finalize(self) -> D::Output {
        let Self { inner, mut outer } = self;
        let mut ih = inner.finalize();
        outer.update(ih.as_ref());
        zeroize(ih.as_mut());
        outer.finalize()
    }

    /// Finishes and compares with the expected `tag`, in constant time.
    ///
    /// # Errors
    ///
    /// [`Error::VerificationFailed`] if the tag does not match.
    pub fn verify(self, tag: &[u8]) -> Result<(), Error> {
        let mut t = self.finalize();
        let ok = ct::eq(t.as_ref(), tag);
        zeroize(t.as_mut());
        if ok {
            Ok(())
        } else {
            Err(Error::VerificationFailed)
        }
    }

    /// One-shot `HMAC(key, data)`.
    #[must_use]
    pub fn mac(key: &[u8], data: &[u8]) -> D::Output {
        let mut h = Self::new(key);
        h.update(data);
        h.finalize()
    }
}

impl<D: MacDigest> fmt::Debug for Hmac<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hmac<{}> {{ .. }}", D::ALGORITHM.name())
    }
}

/// HMAC whose hash function is chosen at run time.
///
/// No `Clone`: copies go through [`HmacAny::duplicate`] (decisions.md
/// §1.1: no implicit `Clone` on key-dependent states).
pub struct HmacAny {
    /// Inner hash, initialized with `K ⊕ ipad`.
    inner: Hasher,
    /// Outer hash, initialized with `K ⊕ opad`.
    outer: Hasher,
}

impl HmacAny {
    /// Explicit copy of the keyed state (no implicit `Clone` on
    /// key-dependent states, decisions.md §1.1).
    #[must_use]
    pub fn duplicate(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            outer: self.outer.clone(),
        }
    }

    /// Creates an HMAC-`alg` context for `key`.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] if `alg` is an extendable-output function
    /// (SHAKE), which cannot be used for HMAC.
    pub fn new(alg: DigestAlgorithm, key: &[u8]) -> Result<Self, Error> {
        crate::selftest::gate(crate::selftest::Family::Hmac)?;
        if alg.is_xof() {
            return Err(Error::Unsupported);
        }
        let pads = Pads::new(alg, key);
        let mut inner = Hasher::new(alg);
        let mut outer = Hasher::new(alg);
        inner.update(pads.ipad());
        outer.update(pads.opad());
        Ok(Self { inner, outer })
    }

    /// Underlying hash algorithm.
    #[must_use]
    pub fn algorithm(&self) -> DigestAlgorithm {
        self.inner.algorithm()
    }

    /// Tag size, in bytes.
    #[must_use]
    pub fn output_len(&self) -> usize {
        self.algorithm().output_len()
    }

    /// Feeds data.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// Finishes, writes the tag at the start of `out` and returns its length.
    ///
    /// # Errors
    ///
    /// [`Error::OutputTooSmall`] if `out` is too short.
    pub fn finalize_into(self, out: &mut [u8]) -> Result<usize, Error> {
        let n = self.output_len();
        if out.len() < n {
            return Err(Error::OutputTooSmall {
                needed: n,
                got: out.len(),
            });
        }
        let Self { inner, mut outer } = self;
        let mut ih = Wiped::new([0u8; MAX_OUTPUT_LEN]);
        let len = inner.finalize_into(&mut ih)?;
        outer.update(ih.get(..len).unwrap_or(&[]));
        outer.finalize_into(out)
    }

    /// Finishes and compares with the expected `tag`, in constant time.
    ///
    /// # Errors
    ///
    /// [`Error::VerificationFailed`] if the tag does not match.
    pub fn verify(self, tag: &[u8]) -> Result<(), Error> {
        let mut t = Wiped::new([0u8; MAX_OUTPUT_LEN]);
        let n = self.finalize_into(&mut t)?;
        let ok = ct::eq(t.get(..n).unwrap_or(&[]), tag);
        if ok {
            Ok(())
        } else {
            Err(Error::VerificationFailed)
        }
    }
}

impl fmt::Debug for HmacAny {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HmacAny<{}> {{ .. }}", self.algorithm().name())
    }
}
