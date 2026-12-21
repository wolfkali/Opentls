//! Hash functions (`docs/specs/crypto-core.md` §1.2).
//!
//! Two ways to use them:
//!
//! - **typed, static**: [`Sha256::digest`], or the [`Digest`] trait for
//!   generic code (HMAC, HKDF, …);
//! - **chosen at run time**: [`DigestAlgorithm`] (the algorithm as data,
//!   resolved from an OpenSSL name) and [`Hasher`] (enum, no allocation or
//!   `dyn`), for the CLI and the C layer.
//!
//! ```
//! use crypto_core::digest::{DigestAlgorithm, Hasher, Sha256};
//!
//! let a = Sha256::digest(b"abc");
//!
//! let alg = DigestAlgorithm::from_name("sha256").unwrap();
//! let mut h = Hasher::new(alg);
//! h.update(b"a");
//! h.update(b"bc");
//! let mut out = [0u8; 64];
//! let n = h.finalize_into(&mut out).unwrap();
//! assert_eq!(&out[..n], &a);
//! ```
//!
//! Active set (`docs/specs/socle-actif.md` §1): SHA-256/384/512,
//! SHA3-256/384/512, SHAKE128/256. **SHA-1** is not a generic digest: its
//! exception is bounded to identifiers, reachable only via
//! [`crate::sha1_id`] (`docs/specs/decisions.md` §1.11); requested by name
//! here, it is refused. MD2, MD4, MD5, MD5-SHA1, SHA-0, RIPEMD-128 and
//! RIPEMD-160 are prohibited (§1.9); SM3, SHA-224 and truncated SHA-2,
//! SHA3-224, Keccak, cSHAKE and BLAKE2 are retired (§1.12):
//! [`DigestAlgorithm::from_name`] then returns [`Error::Prohibited`].
//!
//! Tests: `tests/digest_kat.rs` (vectors for every family,
//! `names_follow_openssl`, `xof_has_no_default_length_like_openssl4`,
//! `finalize_into_rejects_short_buffer`); `tests/digest_oracles.rs`
//! (`every_digest_matches_openssl`).

pub(crate) mod engine;
pub(crate) mod sha1;
pub(crate) mod sha2;
pub(crate) mod sha3;

pub use sha2::{Sha256, Sha256State, Sha384, Sha512};
pub use sha3::{Sha3_256, Sha3_384, Sha3_512, Shake128, Shake256, XofReader};

use crate::Error;

/// Maximum fixed-output digest size, in bytes.
pub const MAX_OUTPUT_LEN: usize = 64;
/// Maximum block size (SHAKE128 rate), in bytes.
pub const MAX_BLOCK_LEN: usize = 168;

/// Statically typed fixed-output hash function.
pub trait Digest: Clone + Default {
    /// Corresponding algorithm.
    const ALGORITHM: DigestAlgorithm;
    /// Digest type (`[u8; N]`).
    type Output: AsRef<[u8]> + AsMut<[u8]> + Copy;

    /// Feeds data.
    fn update(&mut self, data: &[u8]);

    /// Finishes and returns the digest.
    fn finalize(self) -> Self::Output;

    /// One-shot digest of `data`.
    fn digest(data: &[u8]) -> Self::Output {
        let mut h = Self::default();
        h.update(data);
        h.finalize()
    }
}

/// Finishes a context by writing `out.len()` bytes (digest prefix for fixed
/// output, output stream for an XOF).
trait FinalizeOut {
    /// Writes `out.len()` output bytes.
    fn finalize_out(self, out: &mut [u8]);
}

/// Implements `FinalizeOut` for fixed-output functions.
macro_rules! finalize_prefix {
    ($($t:ident),+) => {
        $(impl FinalizeOut for $t {
            fn finalize_out(self, out: &mut [u8]) {
                self.finalize_into_prefix(out);
            }
        })+
    };
}
finalize_prefix!(Sha256, Sha384, Sha512, Sha3_256, Sha3_384, Sha3_512);
impl FinalizeOut for Shake128 {
    fn finalize_out(self, out: &mut [u8]) {
        self.finalize_xof_into(out);
    }
}
impl FinalizeOut for Shake256 {
    fn finalize_out(self, out: &mut [u8]) {
        self.finalize_xof_into(out);
    }
}

/// Single algorithm table: generates [`DigestAlgorithm`] and [`Hasher`].
///
/// The first name is the canonical name printed by OpenSSL 4.0
/// (`openssl dgst`), followed by aliases and the OID.
macro_rules! algorithms {
    ($(
        $(#[$doc:meta])*
        $var:ident => $ty:ident, out: $out:literal, block: $blk:literal,
        xof: $xof:literal, names: [$($n:literal),+ $(,)?];
    )+) => {
        /// Hash algorithm identifier.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum DigestAlgorithm {
            $($(#[$doc])* $var,)+
        }

        impl DigestAlgorithm {
            /// All available algorithms.
            pub const ALL: &'static [Self] = &[$(Self::$var),+];

            /// Digest size in bytes (`0` for an XOF, which has no default length in
            /// OpenSSL 4.0).
            #[must_use]
            pub const fn output_len(self) -> usize {
                match self { $(Self::$var => $out,)+ }
            }

            /// Internal block size (rate for Keccak), in bytes.
            #[must_use]
            pub const fn block_len(self) -> usize {
                match self { $(Self::$var => $blk,)+ }
            }

            /// Extendable-output function (SHAKE)?
            #[must_use]
            pub const fn is_xof(self) -> bool {
                match self { $(Self::$var => $xof,)+ }
            }

            /// Recognized names (OpenSSL 4.0 canonical first, then aliases and OID).
            #[must_use]
            pub const fn names(self) -> &'static [&'static str] {
                match self { $(Self::$var => &[$($n),+],)+ }
            }
        }

        /// Hash context whose algorithm is chosen at run time.
        ///
        /// An enum (not `Box<dyn …>`): no allocation, known size.
        #[derive(Debug, Clone)]
        #[non_exhaustive]
        pub enum Hasher {
            $($(#[$doc])* $var($ty),)+
        }

        impl Hasher {
            /// Creates an empty context for `alg`.
            #[must_use]
            pub fn new(alg: DigestAlgorithm) -> Self {
                match alg { $(DigestAlgorithm::$var => Self::$var($ty::new()),)+ }
            }

            /// Algorithm of this context.
            #[must_use]
            pub fn algorithm(&self) -> DigestAlgorithm {
                match self { $(Self::$var(_) => DigestAlgorithm::$var,)+ }
            }

            /// Feeds data.
            #[inline]
            pub fn update(&mut self, data: &[u8]) {
                match self { $(Self::$var(h) => h.update(data),)+ }
            }

            fn finalize_out(self, out: &mut [u8]) {
                match self { $(Self::$var(h) => h.finalize_out(out),)+ }
            }
        }
    };
}

algorithms! {
    /// SHA-256.
    Sha256 => Sha256, out: 32, block: 64, xof: false,
        names: ["SHA2-256", "SHA-256", "SHA256", "2.16.840.1.101.3.4.2.1"];
    /// SHA-384.
    Sha384 => Sha384, out: 48, block: 128, xof: false,
        names: ["SHA2-384", "SHA-384", "SHA384", "2.16.840.1.101.3.4.2.2"];
    /// SHA-512.
    Sha512 => Sha512, out: 64, block: 128, xof: false,
        names: ["SHA2-512", "SHA-512", "SHA512", "2.16.840.1.101.3.4.2.3"];
    /// SHA3-256.
    Sha3_256 => Sha3_256, out: 32, block: 136, xof: false,
        names: ["SHA3-256", "2.16.840.1.101.3.4.2.8"];
    /// SHA3-384.
    Sha3_384 => Sha3_384, out: 48, block: 104, xof: false,
        names: ["SHA3-384", "2.16.840.1.101.3.4.2.9"];
    /// SHA3-512.
    Sha3_512 => Sha3_512, out: 64, block: 72, xof: false,
        names: ["SHA3-512", "2.16.840.1.101.3.4.2.10"];
    /// SHAKE128 (extendable output).
    Shake128 => Shake128, out: 0, block: 168, xof: true,
        names: ["SHAKE-128", "SHAKE128", "2.16.840.1.101.3.4.2.11"];
    /// SHAKE256 (extendable output).
    Shake256 => Shake256, out: 0, block: 136, xof: true,
        names: ["SHAKE-256", "SHAKE256", "2.16.840.1.101.3.4.2.12"];
}

impl DigestAlgorithm {
    /// Canonical OpenSSL 4.0 name (e.g. `SHA2-256`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self.names().first() {
            Some(n) => n,
            None => "",
        }
    }

    /// Resolves an algorithm name (case-insensitive, like OpenSSL).
    ///
    /// # Errors
    ///
    /// - [`Error::Prohibited`] for a prohibited function (MD2, MD4, MD5,
    ///   MD5-SHA1, SHA-0, RIPEMD-128, RIPEMD-160; decisions.md §1.9), with
    ///   the reason;
    /// - [`Error::UnknownAlgorithm`] if the name is not recognized.
    pub fn from_name(name: &str) -> Result<Self, Error> {
        crate::policy::check_name(name)?;
        Self::ALL
            .iter()
            .copied()
            .find(|alg| alg.names().iter().any(|n| n.eq_ignore_ascii_case(name)))
            .ok_or(Error::UnknownAlgorithm)
    }
}

impl Hasher {
    /// Finishes, writes the digest at the start of `out` and returns its
    /// length.
    ///
    /// # Errors
    ///
    /// - [`Error::OutputTooSmall`] if `out` is shorter than the digest;
    /// - [`Error::InvalidLength`] for an XOF (use [`Hasher::finalize_xof_into`]
    ///   with an explicit length, like OpenSSL 4.0, which no longer has a
    ///   default length for SHAKE).
    pub fn finalize_into(self, out: &mut [u8]) -> Result<usize, Error> {
        let alg = self.algorithm();
        if alg.is_xof() {
            return Err(Error::InvalidLength);
        }
        let needed = alg.output_len();
        let Some(dst) = out.get_mut(..needed) else {
            return Err(Error::OutputTooSmall {
                needed,
                got: out.len(),
            });
        };
        self.finalize_out(dst);
        Ok(needed)
    }

    /// Finishes an XOF, producing exactly `out.len()` bytes.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] if the algorithm is not an XOF.
    pub fn finalize_xof_into(self, out: &mut [u8]) -> Result<(), Error> {
        if !self.algorithm().is_xof() {
            return Err(Error::Unsupported);
        }
        self.finalize_out(out);
        Ok(())
    }
}

/// One-shot digest of `data` with `alg`, written at the start of `out`;
/// returns its length.
///
/// # Errors
///
/// See [`Hasher::finalize_into`].
pub fn hash(alg: DigestAlgorithm, data: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    let mut h = Hasher::new(alg);
    h.update(data);
    h.finalize_into(out)
}
