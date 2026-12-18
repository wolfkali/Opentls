//! Hash_DRBG (NIST SP 800-90A Rev. 1 §10.1.1).
//!
//! Validation: `tests/drbg.rs` (`cavp_vectors`,
//! `drbg_rejects_bad_parameters`, `odd_output_lengths`).

use crate::util::SliceExt;
use core::fmt;

use super::{check_request, digest_strength};
use crate::Error;
use crate::digest::{DigestAlgorithm, Hasher, MAX_OUTPUT_LEN};
use crate::secret::Wiped;
use crate::sys::zeroize;
use crate::util::{add_be, prefix, prefix_mut};

/// Maximum seed length (888 bits).
const MAX_SEED_LEN: usize = 111;

/// Hash_DRBG over any hash function (except XOFs).
///
/// `seedlen` is 440 bits for a digest of at most 256 bits, 888 bits above
/// (SP 800-90A table 2 rule, followed by OpenSSL).
pub struct HashDrbg {
    /// Hash function.
    alg: DigestAlgorithm,
    /// `seedlen` (SP 800-90A table 2).
    seed_len: usize,
    /// State `V` (secret).
    v: [u8; MAX_SEED_LEN],
    /// Constant `C` (secret).
    c: [u8; MAX_SEED_LEN],
    /// Calls since the last (re)seed.
    reseed_counter: u64,
}

/// Hash_df (§10.3.1): `out ← Hash_df(concatenated pieces, 8·out.len())`.
fn hash_df(alg: DigestAlgorithm, pieces: &[&[u8]], out: &mut [u8]) -> Result<(), Error> {
    let bits = u32::try_from(out.len() * 8).map_err(|_| Error::InvalidLength)?;
    let mut tmp = Wiped::new([0u8; MAX_OUTPUT_LEN]);
    let mut counter = 1u8;
    for chunk in out.chunks_mut(alg.output_len()) {
        let mut h = Hasher::new(alg);
        h.update(&[counter]);
        h.update(&bits.to_be_bytes());
        for p in pieces {
            h.update(p);
        }
        h.finalize_into(&mut tmp)?;
        chunk.copy_clamped(prefix(&tmp, chunk.len()));
        counter = counter.wrapping_add(1);
    }
    Ok(())
}

/// `Hash(concatenated pieces)` written to `out`; returns the length.
fn hash_into(alg: DigestAlgorithm, pieces: &[&[u8]], out: &mut [u8]) -> Result<usize, Error> {
    let mut h = Hasher::new(alg);
    for p in pieces {
        h.update(p);
    }
    h.finalize_into(out)
}

impl HashDrbg {
    /// Instantiates the generator.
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
        let seed_len = if alg.output_len() > 32 { 111 } else { 55 };
        let mut drbg = Self {
            alg,
            seed_len,
            v: [0; MAX_SEED_LEN],
            c: [0; MAX_SEED_LEN],
            reseed_counter: 1,
        };
        hash_df(
            alg,
            &[entropy, nonce, pers],
            prefix_mut(&mut drbg.v, seed_len),
        )?;
        drbg.derive_c()?;
        Ok(drbg)
    }

    /// Security strength, in bits.
    #[must_use]
    pub fn security_strength(&self) -> usize {
        digest_strength(self.alg).unwrap_or(0)
    }

    /// `C ← Hash_df(0x00 ‖ V, seedlen)`.
    fn derive_c(&mut self) -> Result<(), Error> {
        let n = self.seed_len;
        hash_df(
            self.alg,
            &[&[0x00], prefix(&self.v, n)],
            prefix_mut(&mut self.c, n),
        )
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
        let n = self.seed_len;
        let mut v = Wiped::new([0u8; MAX_SEED_LEN]);
        hash_df(
            self.alg,
            &[&[0x01], prefix(&self.v, n), entropy, addin],
            prefix_mut(&mut v, n),
        )?;
        self.v = v.0;
        self.derive_c()?;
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
        let n = self.seed_len;
        let mut w = Wiped::new([0u8; MAX_OUTPUT_LEN]);
        if !addin.is_empty() {
            let len = hash_into(self.alg, &[&[0x02], prefix(&self.v, n), addin], &mut w)?;
            add_be(prefix_mut(&mut self.v, n), prefix(&w, len));
        }
        // Hashgen (§10.1.1.4).
        let mut data = self.v;
        for chunk in out.chunks_mut(self.alg.output_len()) {
            hash_into(self.alg, &[prefix(&data, n)], &mut w)?;
            chunk.copy_clamped(prefix(&w, chunk.len()));
            add_be(prefix_mut(&mut data, n), &[1]);
        }
        zeroize(&mut data);
        let len = hash_into(self.alg, &[&[0x03], prefix(&self.v, n)], &mut w)?;
        let v = prefix_mut(&mut self.v, n);
        add_be(v, prefix(&w, len));
        add_be(v, prefix(&self.c, n));
        add_be(v, &self.reseed_counter.to_be_bytes());
        self.reseed_counter += 1;
        Ok(())
    }
}

impl Drop for HashDrbg {
    fn drop(&mut self) {
        zeroize(&mut self.v);
        zeroize(&mut self.c);
    }
}

impl fmt::Debug for HashDrbg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HashDrbg<{}> {{ .. }}", self.alg.name())
    }
}
