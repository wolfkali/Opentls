//! Stateful hash-based signatures, **verification only**
//! (decisions.md §1.35): LMS / HSS and XMSS / XMSS^MT.
//!
//! Specifications implemented:
//! - **RFC 8554** (April 2019), *Leighton-Micali Hash-Based Signatures*:
//!   LM-OTS (§4), LMS (§5) and HSS (§6), SHA-256 parameter sets;
//! - **RFC 9858** (October 2025), *Additional Parameter Sets for HSS/LMS
//!   Hash-Based Signatures*: SHA-256/192, SHAKE256/256 and SHAKE256/192
//!   parameter sets (the LMS sets of NIST SP 800-208 §4);
//! - **RFC 8391** (May 2018), *XMSS: eXtended Merkle Signature Scheme*:
//!   WOTS+ (§3), XMSS (§4.1) and XMSS^MT (§4.2) verification;
//! - **NIST SP 800-208** (October 2020), *Recommendation for Stateful
//!   Hash-Based Signature Schemes*: the approved parameter sets (§4, §5) and
//!   the SHA-256/192, SHAKE256/256 and SHAKE256/192 instantiations of the
//!   XMSS functions (§5.2 to §5.4).
//!
//! Supported parameter sets — exactly those approved by SP 800-208:
//! - LMS: the 20 LMS types `0x05`–`0x18` (SHA-256/256, SHA-256/192,
//!   SHAKE256/256, SHAKE256/192; heights 5, 10, 15, 20, 25) and the 16 LM-OTS
//!   types `0x01`–`0x10` (`w` = 1, 2, 4, 8), HSS with 1 to 8 levels;
//! - XMSS: `0x01`–`0x03` (SHA2_{10,16,20}_256) and `0x0D`–`0x15`
//!   (SHA2_*_192, SHAKE256_*_256, SHAKE256_*_192);
//! - XMSS^MT: `0x01`–`0x08` (SHA2_*_256) and `0x21`–`0x38` (SHA2_*_192,
//!   SHAKE256_*_256, SHAKE256_*_192).
//!
//! The RFC 8391 sets that SP 800-208 does not approve (SHA2_*_512, and the
//! SHAKE128-based `SHAKE_*_256` and `SHAKE_*_512`) are refused with
//! [`Error::Unsupported`]: RFC 9802 (HSS and XMSS in X.509) defers to SP
//! 800-208, and no profile in use needs them.
//!
//! Policy checks beyond the bare verification algorithms (stricter, never
//! rejecting a signature SP 800-208 allows): an LMS public key or signature
//! whose LMS and LM-OTS types use different hash functions is refused, and
//! every level of an HSS signature must use the hash function of the top
//! level (SP 800-208 §4). Inputs are parsed strictly (exact lengths, no
//! trailing bytes, leaf index below `2^h`).
//!
//! No signing and no private key types: a stateful private key must never
//! reuse a one-time key, which software cannot guarantee across backups,
//! snapshots and clones (SP 800-208 §8); private keys are refused at the
//! format layer (`formats-store`).
//!
//! Constant time is not required: verification handles only public data.
//! Every length taken from the input is checked before use, all arithmetic
//! on such values is checked, and every loop is bounded by the parameter
//! set (anti-DoS: at most 8 HSS levels, signature sizes capped by
//! [`HSS_MAX_SIGNATURE_LEN`] and [`XMSS_MAX_SIGNATURE_LEN`]).
//!
//! Validation: `tests/pqc_hbs.rs` (RFC 8554 Appendix F, RFC 9858 Appendix A,
//! NIST ACVP `LMS-sigVer` vectors, XMSS reference implementation vectors,
//! negative tests), RFC 9802 example certificates in `pki-x509`.

pub mod lms;
pub mod xmss;

pub use lms::{
    HSS_MAX_LEVELS, HSS_MAX_SIGNATURE_LEN, HssPublicKey, LmOtsParams, LmsParams, LmsPublicKey,
};
pub use xmss::{XMSS_MAX_SIGNATURE_LEN, XmssMtParams, XmssMtPublicKey, XmssParams, XmssPublicKey};

use crate::Error;
use crate::digest::{Sha256, Shake256};

/// Hash function of a parameter set (RFC 9858 §2, SP 800-208 §5).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum HbsHash {
    /// SHA-256, 32-byte output.
    Sha256,
    /// SHA-256 truncated to its first 24 bytes (SHA-256/192).
    Sha256_192,
    /// SHAKE256 with a 32-byte output (SHAKE256/256).
    Shake256,
    /// SHAKE256 with a 24-byte output (SHAKE256/192).
    Shake256_192,
}

impl HbsHash {
    /// Output size `n` (or `m`), in bytes.
    #[must_use]
    pub const fn output_len(self) -> usize {
        match self {
            Self::Sha256 | Self::Shake256 => 32,
            Self::Sha256_192 | Self::Shake256_192 => 24,
        }
    }

    /// Family of index `i` in the order shared by the code point tables
    /// (RFC 9858 Tables 1 and 2, SP 800-208 §5): SHA-256, SHA-256/192,
    /// SHAKE256/256, SHAKE256/192.
    const fn from_index(i: u32) -> Option<Self> {
        match i {
            0 => Some(Self::Sha256),
            1 => Some(Self::Sha256_192),
            2 => Some(Self::Shake256),
            3 => Some(Self::Shake256_192),
            _ => None,
        }
    }
}

/// Largest hash output of the supported sets.
pub(crate) const MAX_N: usize = 32;

/// Hash output; only the first `n` bytes are meaningful, the rest is zero.
pub(crate) type Node = [u8; MAX_N];

/// Incremental hash of one of the [`HbsHash`] functions.
pub(crate) struct Hasher {
    /// Output size.
    n: usize,
    /// Underlying function.
    inner: Inner,
}

/// Engine behind a [`Hasher`]. Short-lived stack value: boxing the larger
/// SHAKE state would allocate once per hash call.
#[allow(clippy::large_enum_variant)]
enum Inner {
    /// SHA-256 (output truncated to `n`).
    Sha(Sha256),
    /// SHAKE256 (`n` output bytes).
    Shake(Shake256),
}

impl Hasher {
    /// Starts a hash with `f`.
    pub(crate) fn new(f: HbsHash) -> Self {
        let inner = match f {
            HbsHash::Sha256 | HbsHash::Sha256_192 => Inner::Sha(Sha256::new()),
            HbsHash::Shake256 | HbsHash::Shake256_192 => Inner::Shake(Shake256::new()),
        };
        Self {
            n: f.output_len(),
            inner,
        }
    }

    /// Feeds `data`.
    pub(crate) fn update(&mut self, data: &[u8]) {
        match &mut self.inner {
            Inner::Sha(h) => h.update(data),
            Inner::Shake(h) => h.update(data),
        }
    }

    /// Output (`n` bytes, zero padded to [`MAX_N`]).
    pub(crate) fn finish(self) -> Node {
        let mut out = [0u8; MAX_N];
        match self.inner {
            Inner::Sha(h) => {
                let d = h.finalize();
                crate::util::copy_at(&mut out, 0, crate::util::prefix(&d, self.n));
            }
            Inner::Shake(h) => h.finalize_xof_into(crate::util::prefix_mut(&mut out, self.n)),
        }
        out
    }
}

/// Bounded reader over a public byte string; every failure is reported as
/// `err`.
pub(crate) struct Cursor<'a> {
    /// Bytes not read yet.
    rest: &'a [u8],
    /// Error returned when the input is too short or too long.
    err: Error,
}

impl<'a> Cursor<'a> {
    /// Reader over `b`.
    pub(crate) const fn new(b: &'a [u8], err: Error) -> Self {
        Self { rest: b, err }
    }

    /// Next `n` bytes.
    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let (head, tail) = self.rest.split_at_checked(n).ok_or(self.err)?;
        self.rest = tail;
        Ok(head)
    }

    /// `count · size` bytes, computed without overflow.
    pub(crate) fn take_n(&mut self, count: usize, size: usize) -> Result<&'a [u8], Error> {
        let len = count.checked_mul(size).ok_or(self.err)?;
        self.take(len)
    }

    /// Next big-endian `u32`.
    pub(crate) fn u32(&mut self) -> Result<u32, Error> {
        let b: [u8; 4] = self.take(4)?.try_into().map_err(|_| self.err)?;
        Ok(u32::from_be_bytes(b))
    }

    /// Big-endian `u32` at the start of the remaining bytes, not consumed.
    pub(crate) fn peek_u32(&self) -> Result<u32, Error> {
        Cursor::new(self.rest, self.err).u32()
    }

    /// Requires that every byte was read.
    pub(crate) fn finish(self) -> Result<(), Error> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(self.err)
        }
    }
}

/// `Ok` if the first `n` bytes of `computed` equal `expected` (public
/// values: a plain comparison is enough).
pub(crate) fn check_root(computed: &Node, expected: &[u8]) -> Result<(), Error> {
    if crate::util::prefix(computed, expected.len()) == expected && expected.len() <= MAX_N {
        Ok(())
    } else {
        Err(Error::VerificationFailed)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn truncated_hashes_match_rfc9858() {
        // RFC 9858 §2.1: SHA-256/192("abc").
        let mut h = Hasher::new(HbsHash::Sha256_192);
        h.update(b"abc");
        let d = h.finish();
        assert_eq!(
            &d[..24],
            &[
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
                0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c
            ]
        );
        assert_eq!(&d[24..], &[0; 8]);
        // SHAKE256/192 is a prefix of SHAKE256/256.
        let mut a = Hasher::new(HbsHash::Shake256_192);
        let mut b = Hasher::new(HbsHash::Shake256);
        a.update(b"abc");
        b.update(b"abc");
        assert_eq!(a.finish()[..24], b.finish()[..24]);
    }

    #[test]
    fn cursor_is_bounded() {
        let mut c = Cursor::new(&[0, 0, 0, 7, 1], Error::VerificationFailed);
        assert_eq!(c.peek_u32().unwrap(), 7);
        assert_eq!(c.u32().unwrap(), 7);
        assert!(c.take_n(usize::MAX, 2).is_err());
        assert!(c.take(2).is_err());
        assert_eq!(c.take(1).unwrap(), &[1]);
        assert!(c.finish().is_ok());
    }
}
