//! SHA-1 (FIPS 180-4), **crate-internal**: reachable only through the
//! identifier API [`crate::sha1_id`] (`docs/specs/decisions.md` §1.11).
//!
//! SHA-1 is collision-broken. It is therefore neither a [`super::Digest`]
//! nor a [`super::DigestAlgorithm`] variant: it cannot be passed to HMAC, a
//! KDF, a DRBG, a signature or OAEP. Compression: [`compress`].
//!
//! Tests: `tests/digest_kat.rs` (`sha1_identifier_vectors`); `pki-x509`
//! differential tests (`x509 -hash`, fingerprints, OCSP).

use super::engine::EngineBe32x5;

mod compress;

/// Initial value of SHA-1 (FIPS 180-4 §5.3.1).
const IV_160: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];

/// Internal SHA-1 context.
#[derive(Clone)]
pub(crate) struct Sha1(EngineBe32x5);

impl Sha1 {
    /// Empty context.
    pub(crate) fn new() -> Self {
        Self(EngineBe32x5::new(IV_160, compress::compress))
    }

    /// Feeds data.
    pub(crate) fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    /// Finishes.
    pub(crate) fn finalize(self) -> [u8; 20] {
        let mut engine = self.0;
        let mut out = [0u8; 20];
        engine.finalize_into(&mut out);
        out
    }
}
