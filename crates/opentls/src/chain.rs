//! Certificate chains and their verification outside TLS (decisions.md
//! §1.34, block 4).
//!
//! - [`CertificateChain`]: certificates as presented by a peer (end entity
//!   first, then intermediates).
//! - [`CertificateChain::verify`]: RFC 5280 path validation against trust
//!   anchors for a [`Purpose`], plus, for [`Purpose::Server`], the RFC 9525
//!   identity check (`subjectAltName` DNS name or IP address, never the
//!   `commonName`): the validation TLS connections apply.
//! - [`Certificate::subject_alt_names`] and [`SubjectAltName`]: the names a
//!   certificate is issued for.
//!
//! The validation is `pki-x509`'s; there is no option that relaxes it.
//!
//! Validation: this module's tests; `tests/pki_validation.rs`.

use crate::error::{Error, Facade, Result};
use crate::pki::{Certificate, TrustStore};
use crate::verify::{VerifiedChain, check_host, verify_path};
use pki_x509::general_name::GeneralName;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::SystemTime;

/// Use a chain is verified for.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Purpose {
    /// TLS server authentication for this host name or IP address: the end
    /// entity must allow server authentication and carry the name in its
    /// `subjectAltName` (RFC 9525).
    Server(String),
    /// TLS client authentication.
    Client,
    /// Path validation only, without extended key usage requirement.
    Any,
}

impl Purpose {
    /// [`Purpose::Server`] for `name`.
    #[must_use]
    pub fn server(name: impl Into<String>) -> Self {
        Self::Server(name.into())
    }
}

/// A certificate chain: end-entity certificate first, then intermediates
/// (the trust anchor may be included; it is matched against the anchors
/// like any other certificate). Never empty.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CertificateChain {
    /// End-entity certificate (shared copy of the first element).
    end_entity: Certificate,
    /// Certificates, end entity first.
    certificates: Vec<Certificate>,
}

impl CertificateChain {
    /// Chain of `certificates` (end entity first).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput) for an
    /// empty list.
    pub fn new(certificates: Vec<Certificate>) -> Result<Self> {
        let end_entity = certificates
            .first()
            .cloned()
            .ok_or_else(|| Error::invalid("empty certificate chain"))?;
        Ok(Self {
            end_entity,
            certificates,
        })
    }

    /// Chain of the `CERTIFICATE` blocks of a PEM text, in order (other
    /// blocks are skipped).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput): invalid
    /// PEM or certificate, or no certificate.
    pub fn from_pem(pem: &[u8]) -> Result<Self> {
        Self::new(Certificate::all_from_pem(pem)?)
    }

    /// The certificates, end entity first.
    #[must_use]
    pub fn certificates(&self) -> &[Certificate] {
        &self.certificates
    }

    /// The end-entity certificate.
    #[must_use]
    pub fn end_entity(&self) -> &Certificate {
        &self.end_entity
    }

    /// PEM encoding of the whole chain.
    ///
    /// # Errors
    ///
    /// Encoding error (in practice none).
    pub fn to_pem(&self) -> Result<String> {
        let mut out = String::new();
        for c in &self.certificates {
            out.push_str(&c.to_pem()?);
        }
        Ok(out)
    }

    /// Verifies the chain against `anchors` for `purpose` at `time` (`None`:
    /// now) and returns the validated path, end entity first, trust anchor
    /// last.
    ///
    /// ```no_run
    /// use opentls::{CertificateChain, Purpose, TrustStore};
    ///
    /// fn check(chain_pem: &[u8], ca_pem: &[u8]) -> opentls::Result<()> {
    ///     let anchors = TrustStore::from_pem(ca_pem)?;
    ///     let chain = CertificateChain::from_pem(chain_pem)?;
    ///     let path = chain.verify(&anchors, &Purpose::server("example.org"), None)?;
    ///     println!("anchored at {:?}", path.anchor().map(|c| c.subject()));
    ///     Ok(())
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Certificate`](crate::ErrorKind::Certificate) with the
    /// reason of the refusal (unknown issuer, expired, bad usage, name
    /// mismatch…); [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput)
    /// for an empty server name or a time outside the representable range.
    pub fn verify(
        &self,
        anchors: &TrustStore,
        purpose: &Purpose,
        time: Option<SystemTime>,
    ) -> Result<VerifiedChain> {
        self.verify_with(anchors, purpose, time, false)
    }

    /// [`Self::verify`]; `experimental_fn_dsa`: accept FN-DSA keys and
    /// signatures (provisional OIDs, decisions.md §1.36).
    pub(crate) fn verify_with(
        &self,
        anchors: &TrustStore,
        purpose: &Purpose,
        time: Option<SystemTime>,
        experimental_fn_dsa: bool,
    ) -> Result<VerifiedChain> {
        let core = match purpose {
            Purpose::Server(name) => {
                if name.is_empty() {
                    return Err(Error::invalid("empty server name"));
                }
                pki_x509::verify::Purpose::SslServer
            }
            Purpose::Client => pki_x509::verify::Purpose::SslClient,
            Purpose::Any => pki_x509::verify::Purpose::Any,
        };
        let verified = verify_path(&self.certificates, anchors, core, time, experimental_fn_dsa)?;
        if let Purpose::Server(name) = purpose {
            check_host(self.end_entity(), name)?;
        }
        Ok(verified)
    }
}

impl TryFrom<Vec<Certificate>> for CertificateChain {
    type Error = Error;

    fn try_from(certificates: Vec<Certificate>) -> Result<Self> {
        Self::new(certificates)
    }
}

/// A name of a certificate's `subjectAltName` extension.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SubjectAltName {
    /// DNS name (`dNSName`), as encoded (A-labels for internationalised
    /// names).
    Dns(String),
    /// IP address (`iPAddress`).
    Ip(IpAddr),
    /// Email address (`rfc822Name`).
    Email(String),
    /// URI (`uniformResourceIdentifier`).
    Uri(String),
}

impl SubjectAltName {
    /// Façade form of a core name (`None` for the kinds not represented).
    fn from_core(name: &GeneralName<'_>) -> Option<Self> {
        Some(match name {
            GeneralName::Dns(s) => Self::Dns((*s).to_owned()),
            GeneralName::Rfc822(s) => Self::Email((*s).to_owned()),
            GeneralName::Uri(s) => Self::Uri((*s).to_owned()),
            GeneralName::Ip(b) => Self::Ip(ip_from_bytes(b)?),
            _ => return None,
        })
    }
}

/// IP address of a 4- or 16-byte `iPAddress`.
fn ip_from_bytes(b: &[u8]) -> Option<IpAddr> {
    if let Ok(v4) = <[u8; 4]>::try_from(b) {
        return Some(IpAddr::V4(Ipv4Addr::from(v4)));
    }
    <[u8; 16]>::try_from(b)
        .ok()
        .map(|v6| IpAddr::V6(Ipv6Addr::from(v6)))
}

/// Façade names of a list of core names (kinds not represented skipped).
pub(crate) fn alt_names(names: &[GeneralName<'_>]) -> Vec<SubjectAltName> {
    names.iter().filter_map(SubjectAltName::from_core).collect()
}

impl Certificate {
    /// Names of the `subjectAltName` extension, in order (empty without the
    /// extension). DNS names, IP addresses, email addresses and URIs are
    /// returned; other kinds (directory names, other names…) are skipped.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput) for a
    /// malformed extension.
    pub fn subject_alt_names(&self) -> Result<Vec<SubjectAltName>> {
        let cert = pki_x509::Certificate::parse(self.der()).facade()?;
        Ok(cert
            .subject_alt_names()
            .facade()?
            .map(|names| alt_names(&names))
            .unwrap_or_default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_chain_is_refused() {
        assert_eq!(
            CertificateChain::new(Vec::new()).unwrap_err().kind(),
            crate::ErrorKind::InvalidInput
        );
        assert!(CertificateChain::try_from(Vec::new()).is_err());
        assert!(CertificateChain::from_pem(b"no PEM here").is_err());
    }

    #[test]
    fn ip_addresses() {
        assert_eq!(
            ip_from_bytes(&[192, 0, 2, 1]),
            Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
        );
        assert_eq!(
            ip_from_bytes(&[0; 16]),
            Some(IpAddr::V6(Ipv6Addr::UNSPECIFIED))
        );
        assert_eq!(ip_from_bytes(&[0; 8]), None);
        assert_eq!(Purpose::server("a"), Purpose::Server("a".to_owned()));
    }
}
