//! Active-set SHA-2 family (FIPS 180-4): SHA-256, SHA-384, SHA-512.
//! SHA-224, SHA-256/192, SHA-512/224 and SHA-512/256 are retired
//! (`docs/specs/decisions.md` §1.12).
//!
//! Tests: `tests/digest_kat.rs` (`sha2_vectors`, `million_a`);
//! `tests/digest_oracles.rs`.

pub(crate) mod sha256;
pub(crate) mod sha512;

use super::engine::{EngineBe32x8, EngineBe64x8, md_hasher};
use crate::arch;

// Initial values (FIPS 180-4 §5.3).
/// Initial value of SHA-256 (FIPS 180-4 §5.3.3).
pub(crate) const IV_256: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];
/// Initial value of SHA-384 (FIPS 180-4 §5.3.4).
const IV_384: [u64; 8] = [
    0xcbbb9d5dc1059ed8,
    0x629a292a367cd507,
    0x9159015a3070dd17,
    0x152fecd8f70e5939,
    0x67332667ffc00b31,
    0x8eb44a8768581511,
    0xdb0c2e0d64f98fa7,
    0x47b5481dbefa4fa4,
];
/// Initial value of SHA-512 (FIPS 180-4 §5.3.5).
pub(crate) const IV_512: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];
md_hasher!(
    /// SHA-256 (FIPS 180-4).
    Sha256, EngineBe32x8, IV_256, arch::sha256_compress(), 32, Sha256
);
md_hasher!(
    /// SHA-384 (FIPS 180-4).
    Sha384, EngineBe64x8, IV_384, arch::sha512_compress(), 48, Sha384
);
md_hasher!(
    /// SHA-512 (FIPS 180-4).
    Sha512, EngineBe64x8, IV_512, arch::sha512_compress(), 64, Sha512
);
