//! HMAC_DRBG (NIST SP 800-90A Rev. 1 §10.1.2).
//!
//! Validation: `tests/drbg.rs` (`cavp_vectors`,
//! `drbg_rejects_bad_parameters`, `odd_output_lengths`).

use crate::util::SliceExt;
use core::fmt;

use super::{check_request, digest_strength};
use crate::Error;
use crate::digest::{DigestAlgorithm, MAX_OUTPUT_LEN};
use crate::mac::HmacAny;
use crate::sys::zeroize;
use crate::util::{prefix, prefix_mut};

/// HMAC_DRBG over any hash function (except XOFs), like OpenSSL's default
/// provider.
pub struct HmacDrbg {
    /// Hash function.
    alg: DigestAlgorithm,
    /// Key `K` (secret).
    k: [u8; MAX_OUTPUT_LEN],
    /// State `V` (secret).
    v: [u8; MAX_OUTPUT_LEN],
    /// Calls since the last (re)seed.
    reseed_counter: u64,
}

impl HmacDrbg {
    /// Instantiates the generator (`entropy ‖ nonce ‖ pers` forms the seed).
    ///
    /// # Errors
    ///
    /// - [`Error::Unsupported`] if `alg` is an XOF;
    /// - [`Error::InvalidLength`] if `entropy` is shorter than the security
    ///   strength of `alg`.
    pub fn new(
        alg: DigestAlgorithm,
        entropy: &[u8],
        nonce: &[u8],
        pers: &[u8],
    ) -> Result<Self, Error> {
        let strength = digest_strength(alg)?;
        if entropy.len() * 8 < strength {
            return Err(Error::InvalidLength);
        }
        Self::new_unchecked(alg, entropy, nonce, pers)
    }

    /// Instantiation without strength check (OpenSSL `HMAC-DRBG-KDF` KDF,
    /// RFC 6979 deterministic nonces).
    pub(crate) fn new_unchecked(
        alg: DigestAlgorithm,
        entropy: &[u8],
        nonce: &[u8],
        pers: &[u8],
    ) -> Result<Self, Error> {
        digest_strength(alg)?;
        let n = alg.output_len();
        let mut drbg = Self {
            alg,
            k: [0; MAX_OUTPUT_LEN],
            v: [0; MAX_OUTPUT_LEN],
            reseed_counter: 1,
        };
        prefix_mut(&mut drbg.v, n).fill(0x01);
        drbg.update(&[entropy, nonce, pers])?;
        Ok(drbg)
    }

    /// Security strength, in bits.
    #[must_use]
    pub fn security_strength(&self) -> usize {
        digest_strength(self.alg).unwrap_or(0)
    }

    /// Reseeds with `entropy` and additional input `addin`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if `entropy` is too short.
    pub fn reseed(&mut self, entropy: &[u8], addin: &[u8]) -> Result<(), Error> {
        if entropy.len() * 8 < self.security_strength() {
            return Err(Error::InvalidLength);
        }
        self.update(&[entropy, addin])?;
        self.reseed_counter = 1;
        Ok(())
    }

    /// Fills `out` (at most [`super::MAX_REQUEST_LEN`] bytes).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if the request is too long,
    /// [`Error::ReseedRequired`] if the reseed interval is reached.
    pub fn generate(&mut self, out: &mut [u8], addin: &[u8]) -> Result<(), Error> {
        check_request(out.len(), self.reseed_counter)?;
        self.generate_unbounded(out, addin)
    }

    /// Generation without request-size limit (internal use: `HMAC-DRBG-KDF`,
    /// RFC 6979).
    pub(crate) fn generate_unbounded(&mut self, out: &mut [u8], addin: &[u8]) -> Result<(), Error> {
        if !addin.is_empty() {
            self.update(&[addin])?;
        }
        let n = self.alg.output_len();
        let keyed = HmacAny::new(self.alg, prefix(&self.k, n))?;
        for chunk in out.chunks_mut(n) {
            let mut m = keyed.duplicate();
            m.update(prefix(&self.v, n));
            m.finalize_into(&mut self.v)?;
            chunk.copy_clamped(prefix(&self.v, chunk.len()));
        }
        self.update(&[addin])?;
        self.reseed_counter += 1;
        Ok(())
    }

    /// HMAC_DRBG_Update (§10.1.2.2); `provided` is the concatenation of the
    /// pieces, never copied.
    fn update(&mut self, provided: &[&[u8]]) -> Result<(), Error> {
        let n = self.alg.output_len();
        let empty = provided.iter().all(|p| p.is_empty());
        for tag in [0x00u8, 0x01] {
            let mut m = HmacAny::new(self.alg, prefix(&self.k, n))?;
            m.update(prefix(&self.v, n));
            m.update(&[tag]);
            for p in provided {
                m.update(p);
            }
            m.finalize_into(&mut self.k)?;
            let mut m = HmacAny::new(self.alg, prefix(&self.k, n))?;
            m.update(prefix(&self.v, n));
            m.finalize_into(&mut self.v)?;
            if empty {
                break;
            }
        }
        Ok(())
    }
}

impl Drop for HmacDrbg {
    fn drop(&mut self) {
        zeroize(&mut self.k);
        zeroize(&mut self.v);
    }
}

impl fmt::Debug for HmacDrbg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HmacDrbg<{}> {{ .. }}", self.alg.name())
    }
}
