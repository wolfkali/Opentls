//! Certificate Transparency (RFC 6962, decisions.md §1.32), without network
//! access: logs supplied by the application ([`CtLog`]), client policy
//! "at least N valid SCTs from distinct logs" ([`CtPolicy`],
//! [`ClientConfigBuilder::certificate_transparency`](crate::ClientConfigBuilder::certificate_transparency)),
//! peer SCTs with their status
//! ([`ClientConnection::peer_signed_certificate_timestamps`](crate::ClientConnection::peer_signed_certificate_timestamps)).
//! Servers send a configured SCT list with
//! [`Identity::with_signed_certificate_timestamps`](crate::Identity::with_signed_certificate_timestamps).
//!
//! SCTs are taken from the certificate extension, the TLS
//! `signed_certificate_timestamp` extension and the stapled OCSP response
//! (when [`ClientConfigBuilder::request_ocsp_stapling`](crate::ClientConfigBuilder::request_ocsp_stapling)
//! is set). Log keys are ECDSA P-256 or RSA of at least 2048 bits.
//!
//! ```no_run
//! # fn main() -> opentls::Result<()> {
//! let logs = opentls::CtLog::from_openssl_log_list(&std::fs::read("ct_log_list.cnf")?)?;
//! let config = opentls::ClientConfig::builder()
//!     .trust_anchors(opentls::TrustAnchors::from_pem_file("ca.pem")?)
//!     .certificate_transparency(opentls::CtPolicy { logs, min_scts: 2 })
//!     .build()?;
//! # let _ = config;
//! # Ok(())
//! # }
//! ```

use crate::Result;
use crate::error::Error;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// A Certificate Transparency log trusted by the application.
#[derive(Clone)]
pub struct CtLog {
    /// Core log.
    pub(crate) inner: pki_x509::ct::CtLog,
}

impl core::fmt::Debug for CtLog {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CtLog")
            .field("name", &self.name())
            .finish_non_exhaustive()
    }
}

/// Milliseconds since the epoch of `t` (0 before the epoch).
fn millis(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

impl CtLog {
    /// Log `name` with the DER `SubjectPublicKeyInfo` `spki` (its log
    /// identifier is the SHA-256 of these bytes).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput):
    /// unreadable key, or a key other than ECDSA P-256 or RSA ≥ 2048 bits.
    pub fn from_spki_der(name: &str, spki: &[u8]) -> Result<Self> {
        pki_x509::ct::CtLog::from_spki_der(name, spki)
            .map(|inner| Self { inner })
            .map_err(Error::pki)
    }

    /// Logs of an OpenSSL `ct_log_list.cnf` file (`enabled_logs = a,b` and
    /// one `[a]` section with `description` and `key` per log), in
    /// `enabled_logs` order.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput): syntax
    /// outside the supported subset (no `$` expansion, quotes, escapes or
    /// directives), no `enabled_logs`, or an enabled log that cannot be
    /// loaded.
    pub fn from_openssl_log_list(text: &[u8]) -> Result<Vec<Self>> {
        let f = pki_x509::ct::parse_log_list_file(text).map_err(Error::pki)?;
        if f.missing_enabled_logs {
            return Err(Error::invalid("log list: no enabled_logs"));
        }
        if f.invalid_entries > 0 {
            return Err(Error::invalid("log list: an enabled log cannot be loaded"));
        }
        Ok(f.logs.into_iter().map(|inner| Self { inner }).collect())
    }

    /// Accepts this log's SCTs only if timestamped in `[not_before,
    /// not_after)` (`None`: unbounded), for a log that was retired or
    /// started recently.
    #[must_use]
    pub fn with_validity(
        self,
        not_before: Option<SystemTime>,
        not_after: Option<SystemTime>,
    ) -> Self {
        Self {
            inner: self
                .inner
                .with_validity(not_before.map(millis), not_after.map(millis)),
        }
    }

    /// Description.
    #[must_use]
    pub fn name(&self) -> &str {
        self.inner.name()
    }

    /// Log identifier (SHA-256 of the DER `SubjectPublicKeyInfo`).
    #[must_use]
    pub fn log_id(&self) -> [u8; 32] {
        *self.inner.id()
    }
}

/// Client Certificate Transparency policy: once the server chain is
/// verified, at least `min_scts` valid SCTs from distinct logs among
/// `logs` are required, otherwise the handshake fails
/// ([`CertificateError::CertificateTransparency`](crate::CertificateError::CertificateTransparency)).
/// `min_scts = 0` evaluates SCTs without requiring any. Disabled unless
/// configured.
#[derive(Debug, Clone)]
pub struct CtPolicy {
    /// Trusted logs.
    pub logs: Vec<CtLog>,
    /// Valid SCTs from distinct logs required.
    pub min_scts: usize,
}

impl CtPolicy {
    /// Core policy.
    pub(crate) fn to_core(&self) -> pki_x509::ct::CtPolicy {
        pki_x509::ct::CtPolicy::new(
            self.logs.iter().map(|l| l.inner.clone()).collect(),
            self.min_scts,
        )
    }
}

/// Where an SCT came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SctSource {
    /// TLS `signed_certificate_timestamp` extension.
    TlsExtension,
    /// Extension of the certificate (precertificate SCT).
    CertificateExtension,
    /// Stapled OCSP response.
    OcspResponse,
}

/// Validation status of an SCT.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SctStatus {
    /// Signed by a trusted log, timestamp acceptable.
    Valid,
    /// Bad signature, future timestamp, outside the log's validity.
    Invalid,
    /// Log not among the trusted ones.
    UnknownLog,
    /// Could not be checked (issuer key unknown for a precertificate SCT).
    Unverified,
    /// SCT version other than v1.
    UnknownVersion,
}

/// A signed certificate timestamp received from the server, with its
/// verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedCertificateTimestamp {
    /// Log identifier (empty for an unknown version).
    log_id: Vec<u8>,
    /// Name of the log, if trusted.
    log_name: Option<String>,
    /// Timestamp (ms since the epoch).
    timestamp_ms: u64,
    /// Source.
    source: SctSource,
    /// Status.
    status: SctStatus,
}

impl SignedCertificateTimestamp {
    /// From a core evaluation entry.
    pub(crate) fn from_core(v: &pki_x509::ct::ValidatedSct) -> Self {
        use pki_x509::ct::{SctSource as S, SctStatus as T};
        Self {
            log_id: v.sct.log_id().to_vec(),
            log_name: v.log_name.clone(),
            timestamp_ms: v.sct.timestamp(),
            source: match v.source {
                S::TlsExtension => SctSource::TlsExtension,
                S::X509Extension => SctSource::CertificateExtension,
                S::OcspResponse => SctSource::OcspResponse,
            },
            status: match v.status {
                T::Valid => SctStatus::Valid,
                T::UnknownLog => SctStatus::UnknownLog,
                T::Unverified => SctStatus::Unverified,
                T::UnknownVersion => SctStatus::UnknownVersion,
                T::Invalid | T::NotSet => SctStatus::Invalid,
            },
        }
    }

    /// Log identifier (SHA-256 of the log key; empty for an unknown
    /// version).
    #[must_use]
    pub fn log_id(&self) -> &[u8] {
        &self.log_id
    }

    /// Name of the log, when it is one of the policy's logs.
    #[must_use]
    pub fn log_name(&self) -> Option<&str> {
        self.log_name.as_deref()
    }

    /// Time the log saw the certificate.
    #[must_use]
    pub fn timestamp(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_millis(self.timestamp_ms)
    }

    /// Where it was found.
    #[must_use]
    pub const fn source(&self) -> SctSource {
        self.source
    }

    /// Validation status.
    #[must_use]
    pub const fn status(&self) -> SctStatus {
        self.status
    }
}
