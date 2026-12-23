//! **Registry of bounded exceptions** to the blacklist (CLAUDE.md §0.2,
//! `docs/specs/exceptions.md`).
//!
//! A few prohibited or restricted constructions stay reachable, each for one
//! narrow use fixed by a decision of `docs/specs/decisions.md` (SHA-1 as an
//! identifier, AES-CBC inside PBES2, hardened TLS 1.2…). Their bounds are
//! enforced by typing and visibility where they live (`sha1_id`,
//! `cipher::pbes2_cbc`, `pub(crate)` modes, …); this module only **names**
//! them in one closed enum ([`Exception`]) and **records** each time one is
//! granted, so that an application or a test can see which exceptions a
//! process actually used.
//!
//! - Every grant site calls [`grant`] with its variant (greppable:
//!   `exception::grant(`). Adding a variant requires a decision in
//!   `docs/specs/decisions.md` and a row in `docs/specs/exceptions.md`.
//! - Observation: process-wide counters ([`count`], [`snapshot`]), per-thread
//!   counters ([`thread_count`], exact even when tests run in parallel) and
//!   an optional observer callback ([`set_observer`]). No lock: relaxed
//!   atomics, a thread-local array and a `OnceLock` read; no logging
//!   dependency.
//! - Recording never changes behaviour: [`grant`] returns nothing and cannot
//!   fail. Calls made by the power-on self-tests (KATs) are not recorded.
//!
//! Tests: this module's unit tests and `tests/exceptions.rs` (each exception
//! granted only in its scope).

use core::cell::Cell;
use core::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

/// Bounded exception to the blacklist, with its deciding section.
///
/// Closed list: each variant is granted at the sites listed in
/// `docs/specs/exceptions.md` and nowhere else.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Exception {
    /// SHA-1 as a `CApath` index / subject hash (§1.11, case 1).
    Sha1CapathIndex,
    /// SHA-1 `subjectKeyIdentifier` on explicit request (§1.11, case 2).
    Sha1SubjectKeyId,
    /// SHA-1 OCSP `CertID` / by-key `ResponderID` (§1.11, case 3).
    Sha1OcspId,
    /// SHA-1 display / compatibility fingerprint (§1.11, case 4).
    Sha1Fingerprint,
    /// SHA-1 plain digest in the C ABI (`EVP_sha1()` with `EVP_Digest*`,
    /// `X509_digest`…; §1.29, case 5).
    Sha1CAbiDigest,
    /// AES-CBC with PKCS#7 padding, only inside PBES2 (PKCS#8 / PKCS#12;
    /// §1.12).
    AesCbcInPbes2,
    /// AES-256-CTR, only inside PASETO `v5.local` (§1.24).
    AesCtrInPasetoV5,
    /// One-block AES-ECB / ChaCha20 header-protection mask (DTLS 1.3 record
    /// numbers; §1.19, §1.20).
    HeaderProtectionMask,
    /// HPKE base mode, only for ECH (§1.20).
    HpkeForEch,
    /// Hardened TLS 1.2 / DTLS 1.2 handshake on explicit request (§1.18).
    Tls12Hardened,
    /// RSASSA-PKCS1-v1_5 signature or verification with a base digest
    /// (§1.25).
    RsaPkcs1v15Signature,
    /// RSASSA-PKCS1-v1_5 without `DigestInfo` (C ABI `EVP_PKEY_sign` /
    /// `verify` / `verify_recover` without a signature digest; §1.25).
    RsaPkcs1v15WithoutDigest,
}

/// Number of variants of [`Exception`].
pub const COUNT: usize = Exception::ALL.len();

impl Exception {
    /// Every exception, in registry order (index of [`Self::index`]).
    pub const ALL: [Self; 12] = [
        Self::Sha1CapathIndex,
        Self::Sha1SubjectKeyId,
        Self::Sha1OcspId,
        Self::Sha1Fingerprint,
        Self::Sha1CAbiDigest,
        Self::AesCbcInPbes2,
        Self::AesCtrInPasetoV5,
        Self::HeaderProtectionMask,
        Self::HpkeForEch,
        Self::Tls12Hardened,
        Self::RsaPkcs1v15Signature,
        Self::RsaPkcs1v15WithoutDigest,
    ];

    /// Position in [`Self::ALL`] and in [`snapshot`].
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::Sha1CapathIndex => 0,
            Self::Sha1SubjectKeyId => 1,
            Self::Sha1OcspId => 2,
            Self::Sha1Fingerprint => 3,
            Self::Sha1CAbiDigest => 4,
            Self::AesCbcInPbes2 => 5,
            Self::AesCtrInPasetoV5 => 6,
            Self::HeaderProtectionMask => 7,
            Self::HpkeForEch => 8,
            Self::Tls12Hardened => 9,
            Self::RsaPkcs1v15Signature => 10,
            Self::RsaPkcs1v15WithoutDigest => 11,
        }
    }

    /// Stable short name (for traces and reports).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sha1CapathIndex => "sha1-capath-index",
            Self::Sha1SubjectKeyId => "sha1-subject-key-id",
            Self::Sha1OcspId => "sha1-ocsp-id",
            Self::Sha1Fingerprint => "sha1-fingerprint",
            Self::Sha1CAbiDigest => "sha1-c-abi-digest",
            Self::AesCbcInPbes2 => "aes-cbc-in-pbes2",
            Self::AesCtrInPasetoV5 => "aes-ctr-in-paseto-v5",
            Self::HeaderProtectionMask => "header-protection-mask",
            Self::HpkeForEch => "hpke-for-ech",
            Self::Tls12Hardened => "tls12-hardened",
            Self::RsaPkcs1v15Signature => "rsa-pkcs1v15-signature",
            Self::RsaPkcs1v15WithoutDigest => "rsa-pkcs1v15-without-digest",
        }
    }

    /// Deciding section of `docs/specs/decisions.md`.
    #[must_use]
    pub const fn decision(self) -> &'static str {
        match self {
            Self::Sha1CapathIndex => "§1.11 case 1",
            Self::Sha1SubjectKeyId => "§1.11 case 2",
            Self::Sha1OcspId => "§1.11 case 3",
            Self::Sha1Fingerprint => "§1.11 case 4",
            Self::Sha1CAbiDigest => "§1.29 (§1.11 case 5)",
            Self::AesCbcInPbes2 => "§1.12",
            Self::AesCtrInPasetoV5 => "§1.24",
            Self::HeaderProtectionMask => "§1.19, §1.20",
            Self::HpkeForEch => "§1.20",
            Self::Tls12Hardened => "§1.18",
            Self::RsaPkcs1v15Signature | Self::RsaPkcs1v15WithoutDigest => "§1.25",
        }
    }

    /// One-line scope: where the exception applies.
    #[must_use]
    pub const fn scope(self) -> &'static str {
        match self {
            Self::Sha1CapathIndex => "X509_NAME_hash, x509 -hash, CApath lookup",
            Self::Sha1SubjectKeyId => "SKI issuance with an explicit hash:sha1 option",
            Self::Sha1OcspId => "OCSP CertID and by-key ResponderID",
            Self::Sha1Fingerprint => "certificate and CRL fingerprints (display)",
            Self::Sha1CAbiDigest => "EVP_Digest*, X509_digest, X509_NAME_digest (plain hash)",
            Self::AesCbcInPbes2 => "PBES2 in PKCS#8 and PKCS#12 (formats-store)",
            Self::AesCtrInPasetoV5 => "PASETO v5.local, after the HMAC check",
            Self::HeaderProtectionMask => "DTLS 1.3 record number encryption (5-byte mask)",
            Self::HpkeForEch => "Encrypted Client Hello (tls-proto)",
            Self::Tls12Hardened => "TLS 1.2 / DTLS 1.2 with ECDHE + AEAD + EMS, opt-in",
            Self::RsaPkcs1v15Signature => {
                "X.509, CSR, CRL, OCSP, composites, dgst, C ABI signatures"
            }
            Self::RsaPkcs1v15WithoutDigest => "C ABI EVP_PKEY_sign / verify without a digest",
        }
    }
}

impl core::fmt::Display for Exception {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.name())
    }
}

/// Process-wide grant counters, indexed by [`Exception::index`].
static COUNTS: [AtomicU64; COUNT] = [const { AtomicU64::new(0) }; COUNT];
/// Optional observer, set once.
static OBSERVER: OnceLock<fn(Exception)> = OnceLock::new();

std::thread_local! {
    /// Grant counters of the calling thread.
    static THREAD_COUNTS: [Cell<u64>; COUNT] = const { [const { Cell::new(0) }; COUNT] };
}

/// Records that exception `e` is being granted at the call site.
///
/// Cheap (one relaxed atomic add, one thread-local add, one `OnceLock`
/// read) and infallible: behaviour never depends on the trace. Ignored while
/// a power-on self-test runs on this thread.
pub fn grant(e: Exception) {
    if crate::selftest::in_kat() {
        return;
    }
    let i = e.index();
    if let Some(c) = COUNTS.get(i) {
        c.fetch_add(1, Ordering::Relaxed);
    }
    // `try_with`: no panic during thread teardown.
    let _ = THREAD_COUNTS.try_with(|t| {
        if let Some(c) = t.get(i) {
            c.set(c.get().saturating_add(1));
        }
    });
    if let Some(f) = OBSERVER.get() {
        f(e);
    }
}

/// Number of grants of `e` in the whole process since start.
#[must_use]
pub fn count(e: Exception) -> u64 {
    COUNTS
        .get(e.index())
        .map_or(0, |c| c.load(Ordering::Relaxed))
}

/// Number of grants of `e` made by the calling thread.
#[must_use]
pub fn thread_count(e: Exception) -> u64 {
    THREAD_COUNTS
        .try_with(|t| t.get(e.index()).map_or(0, Cell::get))
        .unwrap_or(0)
}

/// Process-wide counters of every exception, in [`Exception::ALL`] order.
#[must_use]
pub fn snapshot() -> [(Exception, u64); COUNT] {
    Exception::ALL.map(|e| (e, count(e)))
}

/// Per-thread counters of every exception, in [`Exception::ALL`] order.
#[must_use]
pub fn thread_snapshot() -> [(Exception, u64); COUNT] {
    Exception::ALL.map(|e| (e, thread_count(e)))
}

/// Installs an observer called on every grant (any thread). It may be set
/// only once per process; it must be fast and must not panic.
///
/// # Errors
///
/// Returns `Err(f)` if an observer is already installed.
pub fn set_observer(f: fn(Exception)) -> Result<(), fn(Exception)> {
    OBSERVER.set(f)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_is_consistent() {
        for (i, e) in Exception::ALL.iter().enumerate() {
            assert_eq!(e.index(), i);
            assert!(e.decision().starts_with('§'));
            assert!(!e.scope().is_empty());
        }
        let mut names: Vec<&str> = Exception::ALL.iter().map(|e| e.name()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), COUNT);
    }

    #[test]
    fn grant_is_counted_per_thread_and_globally() {
        let e = Exception::HeaderProtectionMask;
        let (g0, t0) = (count(e), thread_count(e));
        grant(e);
        grant(e);
        assert_eq!(thread_count(e), t0 + 2);
        assert!(count(e) >= g0 + 2);
        let other = std::thread::spawn(move || thread_count(e))
            .join()
            .unwrap_or(u64::MAX);
        assert_eq!(other, 0);
    }
}
