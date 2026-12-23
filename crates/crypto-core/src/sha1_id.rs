//! **SHA-1 API dedicated to identifiers** (`docs/specs/decisions.md`
//! §1.11): the only access point to SHA-1 in OpenTLS.
//!
//! SHA-1 is collision-broken. It is allowed **only** for identifiers and
//! indexes where no security property depends on its collision resistance.
//! Each call names its use case ([`Sha1Use`]): the closed list of §1.11
//! cases is thus checked at compile time, and every call site is greppable
//! (`Sha1Use::`).
//!
//! SHA-1 is **not** a [`crate::digest::DigestAlgorithm`]: it cannot be used
//! for HMAC, a KDF or PRF, a DRBG, a signature or OAEP. Requested by name as
//! a generic digest (`SHA1`, `SHA-1`, OID `1.3.14.3.2.26`), it is refused
//! ([`crate::policy::check_name`] → [`crate::Error::Prohibited`]).
//!
//! Tests: `tests/digest_kat.rs` (`sha1_identifier_vectors`, FIPS 180-4
//! vectors); `pki-x509` differential tests (`x509 -hash`,
//! `-fingerprint -sha1`, OCSP `CertID` and `ResponderID`).

use crate::digest::sha1::Sha1;
use crate::policy::exception::{self, Exception};

/// SHA-1 identifier size, in bytes.
pub const SHA1_LEN: usize = 20;

/// Allowed use cases (§1.11). Any new value requires an explicit decision
/// added to `docs/specs/decisions.md` §1.11.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sha1Use {
    /// Case 1: `CApath` index / subject hash (`X509_NAME_hash`, `x509 -hash`).
    /// Trust comes from path validation.
    CapathIndex,
    /// Case 2: `subjectKeyIdentifier` by the RFC 5280 §4.2.1.2 SHA-1 method,
    /// on explicit compatibility request (the OpenTLS default is the RFC 7093
    /// SHA-256 method).
    SubjectKeyId,
    /// Case 3: OCSP identifiers — `CertID` when the peer or responder requires
    /// it, by-key `ResponderID` (`KeyHash`, SHA-1 mandated by RFC 6960 §4.2.1).
    Ocsp,
    /// Case 4: display and compatibility fingerprints (`-fingerprint -sha1`);
    /// never a trust decision.
    Fingerprint,
    /// Case 5 (`docs/specs/decisions.md` §1.29): plain digest in the C ABI
    /// (`EVP_sha1()` with `EVP_Digest*`, `X509_digest`, …), used by
    /// programs such as nginx for cache partition keys. Only through
    /// [`Sha1IdHasher`] / [`sha1_identifier`]: every consumer that would give
    /// SHA-1 a security role (signature, MAC, KDF, PRF, MGF1, TLS) still
    /// refuses it.
    CAbiDigest,
}

impl Sha1Use {
    /// Case number in `docs/specs/decisions.md` §1.11.
    #[must_use]
    pub const fn case(self) -> u8 {
        match self {
            Self::CapathIndex => 1,
            Self::SubjectKeyId => 2,
            Self::Ocsp => 3,
            Self::Fingerprint => 4,
            Self::CAbiDigest => 5,
        }
    }

    /// Matching entry of the exception registry
    /// ([`crate::policy::exception`]).
    #[must_use]
    pub const fn exception(self) -> Exception {
        match self {
            Self::CapathIndex => Exception::Sha1CapathIndex,
            Self::SubjectKeyId => Exception::Sha1SubjectKeyId,
            Self::Ocsp => Exception::Sha1OcspId,
            Self::Fingerprint => Exception::Sha1Fingerprint,
            Self::CAbiDigest => Exception::Sha1CAbiDigest,
        }
    }
}

/// Incremental SHA-1 for an allowed use case (§1.11), needed when the input
/// arrives in pieces (`EVP_DigestUpdate`, decisions.md §1.29). Clonable
/// (`EVP_MD_CTX_copy`); it is not a [`crate::digest::Hasher`] and cannot be
/// passed to HMAC, a KDF or a signature.
#[derive(Clone)]
pub struct Sha1IdHasher {
    /// Internal state.
    inner: Sha1,
}

impl Sha1IdHasher {
    /// Empty state for use case `usage`.
    #[must_use]
    pub fn new(usage: Sha1Use) -> Self {
        // As in `sha1_identifier`: the use case documents and traces the call.
        exception::grant(usage.exception());
        Self { inner: Sha1::new() }
    }

    /// Feeds data.
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// Finishes and returns the 20-byte digest.
    #[must_use]
    pub fn finalize(self) -> [u8; SHA1_LEN] {
        self.inner.finalize()
    }
}

impl core::fmt::Debug for Sha1IdHasher {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Sha1IdHasher(..)")
    }
}

/// SHA-1 of the concatenation of `parts`, for use case `usage`.
#[must_use]
pub fn sha1_identifier(usage: Sha1Use, parts: &[&[u8]]) -> [u8; SHA1_LEN] {
    // The use case does not change the computation: it documents, restricts
    // the call to the closed §1.11 list and traces it.
    exception::grant(usage.exception());
    let mut h = Sha1::new();
    for p in parts {
        h.update(p);
    }
    h.finalize()
}
