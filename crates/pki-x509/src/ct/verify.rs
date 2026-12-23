//! SCT verification ([`SctVerifier`], OpenSSL's `SCT_validate`) and the
//! "at least N valid SCTs from distinct logs" policy ([`CtPolicy`]).
//!
//! Status of an SCT, in this order (as OpenSSL):
//!
//! 1. version other than v1: [`SctStatus::UnknownVersion`];
//! 2. log identifier not in the list: [`SctStatus::UnknownLog`];
//! 3. precertificate SCT without the issuer's key, or certificate both
//!    poisoned and carrying SCTs: [`SctStatus::Unverified`];
//! 4. otherwise [`SctStatus::Valid`] when the signature verifies with the
//!    log key over the signed entry of the source's entry type, the
//!    timestamp is not later than the verification time and the log's
//!    validity interval admits it; [`SctStatus::Invalid`] in any other
//!    case (including an `x509_entry` SCT on a precertificate and a
//!    signature algorithm that does not match the log key).

use formats_store::key::PublicKey;
use formats_store::signature::SignatureAlgorithm;

use super::{
    CtLog, LogEntryType, SIG_ECDSA, SIG_RSA, Sct, SctSource, SctStatus, SignedEntry,
    is_precertificate, precert_tbs, sha256,
};
use crate::Error;
use crate::certificate::Certificate;
use crypto_core::digest::DigestAlgorithm;

/// Verification context of the SCTs of one certificate (OpenSSL's
/// `CT_POLICY_EVAL_CTX` + `SCT_CTX`).
#[derive(Debug)]
pub struct SctVerifier<'a> {
    /// Certificate (DER).
    cert: &'a [u8],
    /// Issuer's DER `SubjectPublicKeyInfo`, if known.
    issuer_spki: Option<&'a [u8]>,
    /// Known logs.
    logs: &'a [CtLog],
    /// Verification time (ms since the epoch).
    time_ms: u64,
    /// `x509_entry`, if the certificate is not a precertificate.
    x509: Option<SignedEntry>,
    /// `precert_entry`.
    precert: Precert,
    /// Both poison and SCT extensions: nothing can be verified.
    conflicting: bool,
}

/// `precert_entry` of the certificate.
#[derive(Debug)]
enum Precert {
    /// Usable.
    Ready(SignedEntry),
    /// Unverifiable: issuer unknown, or both poison and SCT extensions
    /// ([`SctStatus::Unverified`]).
    Unverifiable,
    /// Neither extension: no precertificate behind the certificate
    /// ([`SctStatus::Invalid`]).
    Missing,
}

impl<'a> SctVerifier<'a> {
    /// Context for the DER certificate `cert`, issued by the key
    /// `issuer_spki` (DER `SubjectPublicKeyInfo`; `None`: precertificate
    /// SCTs are [`SctStatus::Unverified`]), with the logs `logs`, at
    /// `time_ms` (ms since the epoch).
    ///
    /// # Errors
    ///
    /// Unreadable certificate.
    pub fn new(
        cert: &'a [u8],
        issuer_spki: Option<&'a [u8]>,
        logs: &'a [CtLog],
        time_ms: u64,
    ) -> Result<Self, Error> {
        let c = Certificate::parse(cert)?;
        let x509 = (!is_precertificate(&c)).then(|| SignedEntry::X509(cert.to_vec()));
        let tbs = precert_tbs(&c);
        let conflicting = tbs.is_err();
        let precert = match (issuer_spki, tbs) {
            (Some(spki), Ok(Some(tbs))) => Precert::Ready(SignedEntry::Precert {
                issuer_key_hash: sha256(spki),
                tbs,
            }),
            (Some(_), Ok(None)) => Precert::Missing,
            _ => Precert::Unverifiable,
        };
        Ok(Self {
            cert,
            issuer_spki,
            logs,
            time_ms,
            x509,
            precert,
            conflicting,
        })
    }

    /// Certificate (DER).
    #[must_use]
    pub const fn certificate(&self) -> &'a [u8] {
        self.cert
    }

    /// Issuer's `SubjectPublicKeyInfo`, if known.
    #[must_use]
    pub const fn issuer_spki(&self) -> Option<&'a [u8]> {
        self.issuer_spki
    }

    /// Verification time (ms).
    #[must_use]
    pub const fn time_ms(&self) -> u64 {
        self.time_ms
    }

    /// Log with identifier `id`.
    #[must_use]
    pub fn log(&self, id: &[u8]) -> Option<&'a CtLog> {
        self.logs.iter().find(|l| l.id().as_slice() == id)
    }

    /// Status of `sct` found in `source`.
    #[must_use]
    pub fn status(&self, sct: &Sct, source: SctSource) -> SctStatus {
        self.status_for(sct, source.entry_type())
    }

    /// Status of `sct` for the entry type `entry`.
    #[must_use]
    pub fn status_for(&self, sct: &Sct, entry: LogEntryType) -> SctStatus {
        if !sct.is_v1() {
            return SctStatus::UnknownVersion;
        }
        let Some(log) = self.log(sct.log_id()) else {
            return SctStatus::UnknownLog;
        };
        if self.conflicting {
            return SctStatus::Unverified;
        }
        let signed = match entry {
            LogEntryType::Precert => match &self.precert {
                Precert::Ready(p) => p,
                Precert::Unverifiable => return SctStatus::Unverified,
                Precert::Missing => return SctStatus::Invalid,
            },
            LogEntryType::X509 => match &self.x509 {
                Some(x) => x,
                None => return SctStatus::Invalid,
            },
        };
        if sct.timestamp() > self.time_ms || !log.admits(sct.timestamp()) {
            return SctStatus::Invalid;
        }
        if verify_signature(log, sct, signed) {
            SctStatus::Valid
        } else {
            SctStatus::Invalid
        }
    }
}

/// Checks the signature of `sct` with `log`'s key over `signed`.
fn verify_signature(log: &CtLog, sct: &Sct, signed: &SignedEntry) -> bool {
    let alg = match (log.public_key(), sct.signature_algorithm()) {
        (PublicKey::Ec(_), SIG_ECDSA) => SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
        (PublicKey::Rsa(_), SIG_RSA) => SignatureAlgorithm::RsaPkcs1(DigestAlgorithm::Sha256),
        _ => return false,
    };
    let Ok(data) = Sct::signed_data(sct.timestamp(), sct.extensions(), signed) else {
        return false;
    };
    log.public_key()
        .verify(&alg, &data, sct.signature())
        .is_ok()
}

/// An SCT with its source and status.
#[derive(Clone, Debug)]
pub struct ValidatedSct {
    /// The SCT.
    pub sct: Sct,
    /// Where it was found.
    pub source: SctSource,
    /// Status.
    pub status: SctStatus,
    /// Name of its log, if known.
    pub log_name: Option<String>,
}

/// Result of a [`CtPolicy`] evaluation.
#[derive(Clone, Debug, Default)]
pub struct CtEvaluation {
    /// Every SCT found, with its status.
    pub scts: Vec<ValidatedSct>,
    /// Number of distinct logs with at least one valid SCT.
    pub distinct_valid_logs: usize,
    /// Is the policy satisfied?
    pub satisfied: bool,
}

/// Certificate Transparency policy: at least `min_valid_scts` valid SCTs
/// from distinct logs of `logs`. Disabled unless configured (decisions.md
/// §1.32).
#[derive(Clone, Debug)]
pub struct CtPolicy {
    /// Known logs.
    logs: Vec<CtLog>,
    /// Valid SCTs from distinct logs required.
    min_valid_scts: usize,
}

impl CtPolicy {
    /// Policy over `logs` requiring `min_valid_scts` valid SCTs from
    /// distinct logs (0: SCTs are evaluated but never required).
    #[must_use]
    pub const fn new(logs: Vec<CtLog>, min_valid_scts: usize) -> Self {
        Self {
            logs,
            min_valid_scts,
        }
    }

    /// Known logs.
    #[must_use]
    pub fn logs(&self) -> &[CtLog] {
        &self.logs
    }

    /// Number of valid SCTs from distinct logs required.
    #[must_use]
    pub const fn min_valid_scts(&self) -> usize {
        self.min_valid_scts
    }

    /// Evaluates the SCTs of the DER certificate `cert` issued by the key
    /// `issuer_spki`: those embedded in it, those of the TLS extension
    /// (`tls_list`, raw `SignedCertificateTimestampList`) and those of the
    /// stapled OCSP response `ocsp` (DER), at `time_ms`. A malformed source
    /// contributes no SCT.
    ///
    /// # Errors
    ///
    /// Unreadable certificate.
    pub fn evaluate(
        &self,
        cert: &[u8],
        issuer_spki: Option<&[u8]>,
        tls_list: Option<&[u8]>,
        ocsp: Option<&[u8]>,
        time_ms: u64,
    ) -> Result<CtEvaluation, Error> {
        let v = SctVerifier::new(cert, issuer_spki, &self.logs, time_ms)?;
        let c = Certificate::parse(cert)?;
        let mut found: Vec<(Sct, SctSource)> = Vec::new();
        if let Some(l) = tls_list {
            let list = super::parse_sct_list(l).unwrap_or_default();
            found.extend(list.into_iter().map(|s| (s, SctSource::TlsExtension)));
        }
        if let Some(o) = ocsp {
            let list = super::ocsp_response_scts(o).unwrap_or_default();
            found.extend(list.into_iter().map(|s| (s, SctSource::OcspResponse)));
        }
        let list = super::certificate_scts(&c).unwrap_or_default();
        found.extend(list.into_iter().map(|s| (s, SctSource::X509Extension)));
        let mut out = CtEvaluation::default();
        let mut valid_logs: Vec<Vec<u8>> = Vec::new();
        for (sct, source) in found {
            let status = v.status(&sct, source);
            if status == SctStatus::Valid && !valid_logs.iter().any(|l| l == sct.log_id()) {
                valid_logs.push(sct.log_id().to_vec());
            }
            out.scts.push(ValidatedSct {
                log_name: v.log(sct.log_id()).map(|l| l.name().to_owned()),
                sct,
                source,
                status,
            });
        }
        out.distinct_valid_logs = valid_logs.len();
        out.satisfied = out.distinct_valid_logs >= self.min_valid_scts;
        Ok(out)
    }
}
