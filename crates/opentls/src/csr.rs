//! Certificate signing requests (PKCS#10, RFC 2986; decisions.md §1.34,
//! block 4).
//!
//! - [`CsrBuilder`]: subject (common name, organization, country) and
//!   requested `subjectAltName` names (DNS names, IP addresses, email
//!   addresses), signed with the requester's key: the signature proves
//!   possession of the key.
//! - [`CertificateRequest`]: a request read or built, with its proof of
//!   possession checked on demand ([`CertificateRequest::verify_signature`]).
//!
//! Encoding and signing are `pki-x509`'s (`csr::RequestBuilder`); the
//! signature algorithm follows the key (no algorithm name in the API). The
//! requested names are only a request: the CA decides what it certifies
//! (decisions.md §1.13).
//!
//! Validation: this module's tests; `tests/pki_validation.rs`.

use crate::chain::{SubjectAltName, alt_names};
use crate::error::{Error, Facade, Result};
use crate::keys::KeyPair;
use formats_store::key::PrivateKey;
use pki_x509::csr::{Csr, RequestBuilder, subject_alt_name};
use pki_x509::general_name::GeneralName;
use pki_x509::name::{NameBuilder, StringMask};
use std::net::IpAddr;

/// Builder of a [`CertificateRequest`].
///
/// Setters never fail; `build` checks everything (attribute
/// lengths and characters, name syntax, at least a subject or a name).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CsrBuilder {
    /// `commonName`.
    common_name: Option<String>,
    /// `organizationName`.
    organization: Option<String>,
    /// `countryName` (two letters).
    country: Option<String>,
    /// Requested alternative names, in order.
    names: Vec<RequestedName>,
}

/// One requested alternative name.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RequestedName {
    /// DNS name.
    Dns(String),
    /// IP address.
    Ip(IpAddr),
    /// Email address.
    Email(String),
}

impl CsrBuilder {
    /// Empty request.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Subject `commonName` (`CN`). Informative only: TLS identities are
    /// checked against the alternative names (RFC 9525).
    #[must_use]
    pub fn subject_common_name(mut self, name: impl Into<String>) -> Self {
        self.common_name = Some(name.into());
        self
    }

    /// Subject `organizationName` (`O`).
    #[must_use]
    pub fn organization(mut self, name: impl Into<String>) -> Self {
        self.organization = Some(name.into());
        self
    }

    /// Subject `countryName` (`C`, ISO 3166 two-letter code).
    #[must_use]
    pub fn country(mut self, code: impl Into<String>) -> Self {
        self.country = Some(code.into());
        self
    }

    /// Requests a DNS name (A-labels for internationalised names).
    #[must_use]
    pub fn dns_name(mut self, name: impl Into<String>) -> Self {
        self.names.push(RequestedName::Dns(name.into()));
        self
    }

    /// Requests an IP address.
    #[must_use]
    pub fn ip_address(mut self, ip: IpAddr) -> Self {
        self.names.push(RequestedName::Ip(ip));
        self
    }

    /// Requests an email address.
    #[must_use]
    pub fn email(mut self, address: impl Into<String>) -> Self {
        self.names.push(RequestedName::Email(address.into()));
        self
    }

    /// Builds the request and signs it with `key` (proof of possession);
    /// the signature algorithm follows the key.
    ///
    /// ```
    /// use opentls::{CsrBuilder, KeyPair, SecurityProfile};
    ///
    /// let key = KeyPair::generate(SecurityProfile::PostQuantumHybrid)?;
    /// let request = CsrBuilder::new()
    ///     .subject_common_name("app.example")
    ///     .dns_name("app.example")
    ///     .build(&key)?;
    /// request.verify_signature()?;
    /// # Ok::<(), opentls::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput) for
    /// invalid attributes or names, or a request without subject nor name;
    /// [`ErrorKind::Crypto`](crate::ErrorKind::Crypto) if signing fails.
    pub fn build(&self, key: &KeyPair) -> Result<CertificateRequest> {
        self.build_with_key(key.core()?)
    }

    /// Signs the request with `key` (core key).
    pub(crate) fn build_with_key(&self, key: &PrivateKey) -> Result<CertificateRequest> {
        let mut subject = NameBuilder::new(StringMask::default());
        for (attr, value) in [
            ("C", &self.country),
            ("O", &self.organization),
            ("CN", &self.common_name),
        ] {
            if let Some(v) = value {
                let oid = formats_store::oid::from_openssl_name(attr)
                    .map_err(|_| Error::invalid("unknown name attribute"))?;
                let oid = formats_store::oid::ObjectIdentifier::from_content(&oid)
                    .map_err(|_| Error::invalid("unknown name attribute"))?;
                subject.push(oid, v, false).facade()?;
            }
        }
        if subject.is_empty() && self.names.is_empty() {
            return Err(Error::invalid(
                "a certificate request needs a subject or an alternative name",
            ));
        }
        let ips: Vec<Vec<u8>> = self
            .names
            .iter()
            .map(|n| match n {
                RequestedName::Ip(IpAddr::V4(a)) => a.octets().to_vec(),
                RequestedName::Ip(IpAddr::V6(a)) => a.octets().to_vec(),
                _ => Vec::new(),
            })
            .collect();
        let names: Vec<GeneralName<'_>> = self
            .names
            .iter()
            .zip(&ips)
            .map(|(n, ip)| match n {
                RequestedName::Dns(d) => GeneralName::Dns(d),
                RequestedName::Email(e) => GeneralName::Rfc822(e),
                RequestedName::Ip(_) => GeneralName::Ip(ip),
            })
            .collect();
        let mut extensions = Vec::new();
        if !names.is_empty() {
            // Critical when the subject is empty (RFC 5280 §4.2.1.6).
            extensions.push(subject_alt_name(&names, subject.is_empty()).facade()?);
        }
        let builder = RequestBuilder {
            subject: subject.to_der().facade()?,
        };
        let csr = builder
            .sign_with_extensions(key, None, &extensions)
            .facade()?;
        Ok(CertificateRequest { csr })
    }
}

/// A PKCS#10 certificate signing request.
#[derive(Clone, PartialEq, Eq)]
pub struct CertificateRequest {
    /// Parsed DER request.
    csr: Csr,
}

impl core::fmt::Debug for CertificateRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CertificateRequest")
            .field("subject", &self.subject())
            .finish_non_exhaustive()
    }
}

impl CertificateRequest {
    /// Request from its DER encoding (strict DER, version 1). The signature
    /// is not checked here: call [`Self::verify_signature`].
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput) for a
    /// malformed request.
    pub fn from_der(der: impl Into<Vec<u8>>) -> Result<Self> {
        Ok(Self {
            csr: Csr::from_der(der.into()).facade()?,
        })
    }

    /// First `CERTIFICATE REQUEST` block of a PEM text.
    ///
    /// # Errors
    ///
    /// No request block, invalid PEM or request.
    pub fn from_pem(pem: &[u8]) -> Result<Self> {
        Ok(Self {
            csr: Csr::from_pem(pem).facade()?,
        })
    }

    /// DER encoding.
    #[must_use]
    pub fn to_der(&self) -> Vec<u8> {
        self.csr.der().to_vec()
    }

    /// PEM encoding (`CERTIFICATE REQUEST`).
    ///
    /// # Errors
    ///
    /// Encoding error (in practice none).
    pub fn to_pem(&self) -> Result<String> {
        self.csr.to_pem().facade()
    }

    /// Checks the self-signature (proof of possession of the key).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::BadSignature`](crate::ErrorKind::BadSignature) for a
    /// signature that does not verify; [`ErrorKind::Prohibited`](crate::ErrorKind::Prohibited)
    /// for a refused algorithm (SHA-1, MD5…);
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput) for an
    /// unsupported key.
    pub fn verify_signature(&self) -> Result<()> {
        self.csr.request().facade()?.verify_signature().facade()
    }

    /// Requested subject in RFC 2253 form (unauthenticated); empty if it
    /// cannot be displayed.
    #[must_use]
    pub fn subject(&self) -> String {
        self.csr
            .request()
            .ok()
            .and_then(|r| {
                pki_x509::display::name_print(&r.subject, 0, pki_x509::display::flags::RFC2253).ok()
            })
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default()
    }

    /// Requested alternative names (unauthenticated), as
    /// [`Certificate::subject_alt_names`](crate::Certificate::subject_alt_names).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput) for a
    /// malformed extension.
    pub fn subject_alt_names(&self) -> Result<Vec<SubjectAltName>> {
        let r = self.csr.request().facade()?;
        let Some(ext) = r
            .extensions
            .iter()
            .find(|e| e.oid == pki_x509::extension::oids::SUBJECT_ALT_NAME)
        else {
            return Ok(Vec::new());
        };
        let names = pki_x509::general_name::parse_general_names(ext.value).facade()?;
        Ok(alt_names(&names))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ErrorKind;
    use formats_store::key::KeySpec;
    use std::net::Ipv4Addr;

    fn key() -> PrivateKey {
        PrivateKey::generate(KeySpec::Ed25519).unwrap()
    }

    /// A request built from a key pair of each profile verifies.
    #[test]
    fn build_from_key_pair_of_each_profile() {
        use crate::SecurityProfile;
        for profile in [
            SecurityProfile::Standard,
            SecurityProfile::PostQuantumHybrid,
            SecurityProfile::SovereignPqc,
        ] {
            let key = KeyPair::generate(profile).unwrap();
            let req = CsrBuilder::new()
                .subject_common_name("app.example")
                .dns_name("app.example")
                .build(&key)
                .unwrap();
            req.verify_signature().unwrap();
            let back = CertificateRequest::from_der(req.to_der()).unwrap();
            back.verify_signature().unwrap();
        }
    }

    #[test]
    fn build_read_verify() {
        let k = key();
        let req = CsrBuilder::new()
            .subject_common_name("app.example")
            .organization("Example")
            .country("FR")
            .dns_name("app.example")
            .ip_address(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)))
            .email("ops@app.example")
            .build_with_key(&k)
            .unwrap();
        req.verify_signature().unwrap();
        assert_eq!(req.subject(), "CN=app.example,O=Example,C=FR");
        let names = vec![
            SubjectAltName::Dns("app.example".into()),
            SubjectAltName::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))),
            SubjectAltName::Email("ops@app.example".into()),
        ];
        assert_eq!(req.subject_alt_names().unwrap(), names);
        // PEM and DER round trips.
        let pem = req.to_pem().unwrap();
        let back = CertificateRequest::from_pem(pem.as_bytes()).unwrap();
        assert_eq!(back, req);
        let der = CertificateRequest::from_der(req.to_der()).unwrap();
        der.verify_signature().unwrap();
        assert_eq!(der.subject_alt_names().unwrap(), names);
        assert!(format!("{req:?}").contains("app.example"));
    }

    #[test]
    fn names_only_and_failures() {
        let k = key();
        // Alternative names without subject.
        let req = CsrBuilder::new()
            .dns_name("only.example")
            .build_with_key(&k)
            .unwrap();
        req.verify_signature().unwrap();
        assert_eq!(req.subject(), "");
        // Nothing to request.
        assert_eq!(
            CsrBuilder::new().build_with_key(&k).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        // Country of three letters, bad DNS name, bad email.
        for b in [
            CsrBuilder::new().country("FRA"),
            CsrBuilder::new().dns_name("bad name"),
            CsrBuilder::new().email("no-at-sign"),
            CsrBuilder::new().subject_common_name(""),
        ] {
            assert_eq!(
                b.build_with_key(&k).unwrap_err().kind(),
                ErrorKind::InvalidInput
            );
        }
        // Tampered request: signature refused.
        let mut der = CsrBuilder::new()
            .subject_common_name("tamper.example")
            .build_with_key(&k)
            .unwrap()
            .to_der();
        let pos = der.windows(6).position(|w| w == b"tamper").unwrap();
        der[pos] = b'T';
        let bad = CertificateRequest::from_der(der).unwrap();
        assert!(bad.verify_signature().is_err());
        assert!(CertificateRequest::from_pem(b"nothing").is_err());
        assert!(CertificateRequest::from_der(vec![0x30, 0x00]).is_err());
    }
}
