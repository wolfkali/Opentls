//! **Minimal** structural navigation in an X.509 certificate (RFC 5280
//! §4.1): extraction of the `subjectPublicKeyInfo`, to check that a
//! key matches its certificate in a PKCS#12
//! (`X509_check_private_key`).
//!
//! No validation here: neither signature, nor dates, nor critical extensions.
//! Parsing and validation of certificates belong to `pki-x509`
//! (`CLAUDE.md` §0.1); this module reads only the form of the fields, in strict
//! DER and without copying.
//!
//! Validation: tests of [`crate::pkcs12`] and `tests/pkcs12_oracles.rs`
//! (certificates from `openssl req -x509`).

use crate::Error;
use crate::der::{Reader, Tag};

/// Fields of a `TBSCertificate` useful to containers (views into the DER).
#[derive(Clone, Copy, Debug)]
pub(crate) struct CertRef<'a> {
    /// `subjectPublicKeyInfo` (complete encoding).
    pub(crate) spki: &'a [u8],
}

impl<'a> CertRef<'a> {
    /// Reads the structure of a DER certificate.
    ///
    /// # Errors
    ///
    /// Invalid DER or unexpected structure.
    pub(crate) fn parse(cert: &'a [u8]) -> Result<Self, Error> {
        let mut r = Reader::new(cert);
        let mut c = r.sequence()?;
        r.finish()?;
        let mut tbs = c.sequence()?;
        tbs.explicit(0)?; // version
        tbs.read(Tag::INTEGER)?; // serialNumber
        tbs.read(Tag::SEQUENCE)?; // signature
        tbs.read(Tag::SEQUENCE)?; // issuer
        tbs.read(Tag::SEQUENCE)?; // validity
        tbs.read(Tag::SEQUENCE)?; // subject
        let spki = tbs.read(Tag::SEQUENCE)?.raw;
        tbs.read_optional(Tag::context(1, false))?; // issuerUniqueID
        tbs.read_optional(Tag::context(2, false))?; // subjectUniqueID
        tbs.explicit(3)?; // extensions
        tbs.finish()?;
        Ok(Self { spki })
    }
}
