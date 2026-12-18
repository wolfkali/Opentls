//! X.509 v3 certificates (RFC 5280 §4.1): strict parsing, field and extension
//! access, signature verification, fingerprints.
//!
//! ```text
//! Certificate ::= SEQUENCE { tbsCertificate TBSCertificate,
//!     signatureAlgorithm AlgorithmIdentifier, signatureValue BIT STRING }
//! TBSCertificate ::= SEQUENCE { version [0] EXPLICIT DEFAULT v1,
//!     serialNumber INTEGER, signature AlgorithmIdentifier, issuer Name,
//!     validity SEQUENCE { notBefore Time, notAfter Time }, subject Name,
//!     subjectPublicKeyInfo, issuerUniqueID [1] IMPLICIT OPTIONAL,
//!     subjectUniqueID [2] IMPLICIT OPTIONAL, extensions [3] EXPLICIT OPTIONAL }
//! ```
//!
//! ## Guarantees (decisions.md §1.1, §1.7)
//!
//! - **Strict DER** ([`formats_store::der`]); times in strict DER form.
//! - **Structural consistency** checked at parse time: version v1–v3,
//!   extensions only in v3 and unique identifiers only in v2/v3, inner
//!   signature algorithm equal to the outer one (§4.1.1.2), no duplicate
//!   extension (§4.2), at least one extension if `[3]` is present.
//! - This module **does not judge trust** (dates, chain, usages, revocation):
//!   that is the job of path validation.
//! - **Versions v1 and v2 are read** (OpenSSL compatibility: legacy v1 trust
//!   anchors). In path validation a v1 certificate is only a CA as a
//!   self-signed anchor (`X509_check_ca` = 3); a v1 intermediate fails with
//!   `X509_V_ERR_INVALID_CA`. Issuance emits v3 unless v1 is requested
//!   explicitly ([`crate::issue::CertBuilder::force_v1`]).
//! - Serial number kept as encoded (minimal INTEGER, like OpenSSL): zero,
//!   negative or longer-than-20-byte serials are **read and accepted by path
//!   validation**, even in strict mode, exactly like OpenSSL 4.0
//!   (`openssl verify -x509_strict`); OpenTLS
//!   refuses to **emit** a zero or negative serial
//!   ([`crate::Error::InvalidSerialNumber`]).
//!
//! Validation: module tests; `tests/cert_oracles.rs` (`openssl req -x509`
//! certificates of every key family re-read field by field, signatures
//! verified, tampering rejected).

use crypto_core::digest::DigestAlgorithm;
use crypto_core::sha1_id::{Sha1Use, sha1_identifier};
use formats_store::der::{Reader, Tag, Time};
use formats_store::key::PublicKey;
use formats_store::oid::Oid;
use formats_store::pem::{self, Label};
use formats_store::signature::{self, SignatureAlgorithm};
use formats_store::spki::AlgorithmIdentifier;

use crate::Error;
use crate::extension::{self, BasicConstraints, Extension, KeyUsage, oids};
use crate::general_name::{GeneralName, parse_general_names};
use crate::name::Name;

/// Owned certificate (DER), parsed on construction.
#[derive(Clone, PartialEq, Eq)]
pub struct X509 {
    /// Full DER encoding.
    der: Vec<u8>,
}

impl core::fmt::Debug for X509 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "X509({} bytes)", self.der.len())
    }
}

impl X509 {
    /// Takes ownership of a DER certificate after parsing it.
    ///
    /// # Errors
    ///
    /// As [`Certificate::parse`].
    pub fn from_der(der: Vec<u8>) -> Result<Self, Error> {
        Certificate::parse(&der)?;
        Ok(Self { der })
    }

    /// Reads the first PEM certificate (`CERTIFICATE`, `X509 CERTIFICATE`, or
    /// the certificate of a `TRUSTED CERTIFICATE`).
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] if there is no certificate block; PEM and parse
    /// errors.
    pub fn from_pem(text: &[u8]) -> Result<Self, Error> {
        Self::all_from_pem(text)?
            .into_iter()
            .next()
            .ok_or(Error::NotFound)
    }

    /// Reads all PEM certificates of a text (`CAfile`, chains).
    ///
    /// # Errors
    ///
    /// PEM and parse errors of the first invalid certificate.
    pub fn all_from_pem(text: &[u8]) -> Result<Vec<Self>, Error> {
        let mut out = Vec::new();
        for block in pem::iter(text) {
            let block = block?;
            match block.label() {
                Label::Certificate | Label::X509Certificate => {
                    out.push(Self::from_der(block.decode_public()?)?);
                }
                Label::TrustedCertificate => {
                    let raw = block.decode_public()?;
                    let mut r = Reader::new(&raw);
                    let t = r.read(Tag::SEQUENCE)?;
                    out.push(Self::from_der(t.raw.to_vec())?);
                }
                _ => {}
            }
        }
        Ok(out)
    }

    /// DER encoding.
    #[must_use]
    pub fn der(&self) -> &[u8] {
        &self.der
    }

    /// PEM `CERTIFICATE`.
    ///
    /// # Errors
    ///
    /// Encoding error.
    pub fn to_pem(&self) -> Result<String, Error> {
        Ok(pem::encode_public("CERTIFICATE", &self.der)?)
    }

    /// Parsed view.
    ///
    /// # Errors
    ///
    /// None in practice (parsed on construction).
    pub fn cert(&self) -> Result<Certificate<'_>, Error> {
        Certificate::parse(&self.der)
    }
}

/// Uppercase hex of an INTEGER (two's complement), like
/// `i2a_ASN1_INTEGER`.
pub(crate) fn integer_hex(c: &[u8]) -> String {
    let neg = c.first().is_some_and(|b| b & 0x80 != 0);
    let mag: Vec<u8> = if neg {
        let mut v: Vec<u8> = c.iter().map(|b| !b).collect();
        for b in v.iter_mut().rev() {
            let (x, carry) = b.overflowing_add(1);
            *b = x;
            if !carry {
                break;
            }
        }
        v
    } else {
        c.to_vec()
    };
    let skip = mag.iter().take_while(|&&b| b == 0).count();
    let mag = mag.get(skip..).unwrap_or(&[]);
    let mut s = String::with_capacity(mag.len() * 2 + 1);
    if neg {
        s.push('-');
    }
    if mag.is_empty() {
        s.push_str("00");
    }
    for b in mag {
        s.push_str(&format!("{b:02X}"));
    }
    s
}

/// Verifies signature `sig` over `tbs` with `key` under `alg` (certificates,
/// CSRs, CRLs). MD5 (`md5WithRSAEncryption`, unknown to `formats-store`) is
/// reported as prohibited rather than unknown (§1.9); SHA-1 is rejected by
/// `formats-store`.
pub(crate) fn verify_signed(
    alg: &AlgorithmIdentifier<'_>,
    tbs: &[u8],
    sig: &[u8],
    key: &PublicKey,
) -> Result<(), Error> {
    if alg.oid == Oid::from_dotted("1.2.840.113549.1.1.4") {
        crypto_core::policy::check_name("MD5")?;
    }
    let a = SignatureAlgorithm::from_algorithm(alg)?;
    Ok(key.verify(&a, tbs, sig)?)
}

/// Parsed certificate (views into the DER).
#[derive(Clone, Debug)]
pub struct Certificate<'a> {
    /// Full encoding.
    pub der: &'a [u8],
    /// `TBSCertificate` (full encoding, signed).
    pub tbs: &'a [u8],
    /// Version (0: v1, 1: v2, 2: v3).
    pub version: u64,
    /// v1 encoded explicitly (`[0] { INTEGER 0 }`, not DER, tolerated as
    /// OpenSSL does). Re-encoders that must reproduce the bytes read (the
    /// C ABI's `i2d_X509` after `d2i_X509`) keep it.
    pub explicit_v1: bool,
    /// Serial number (INTEGER content, two's complement).
    pub serial: &'a [u8],
    /// Signature algorithm (outer; identical to the TBS one).
    pub signature_algorithm: AlgorithmIdentifier<'a>,
    /// Issuer.
    pub issuer: Name<'a>,
    /// Start of validity.
    pub not_before: Time,
    /// End of validity.
    pub not_after: Time,
    /// Encoding of `notBefore` (`UTCTime` or `GeneralizedTime`, full element):
    /// the C ABI's `ASN1_TIME`.
    pub not_before_der: &'a [u8],
    /// Encoding of `notAfter`.
    pub not_after_der: &'a [u8],
    /// Subject.
    pub subject: Name<'a>,
    /// `SubjectPublicKeyInfo` (full encoding).
    pub spki: &'a [u8],
    /// `issuerUniqueID` (BIT STRING content).
    pub issuer_uid: Option<&'a [u8]>,
    /// `subjectUniqueID`.
    pub subject_uid: Option<&'a [u8]>,
    /// Extensions, in encoding order.
    pub extensions: Vec<Extension<'a>>,
    /// Signature (BIT STRING content, without unused bits).
    pub signature: &'a [u8],
}

impl<'a> Certificate<'a> {
    /// Parses a DER certificate.
    ///
    /// # Errors
    ///
    /// Invalid DER; [`Error::InvalidVersion`];
    /// [`Error::SignatureAlgorithmMismatch`]; [`Error::DuplicateExtension`];
    /// [`Error::InvalidName`]; [`Error::InvalidExtension`].
    pub fn parse(der: &'a [u8]) -> Result<Self, Error> {
        let mut r = Reader::new(der);
        let mut c = r.sequence()?;
        r.finish()?;
        let tbs_t = c.read(Tag::SEQUENCE)?;
        let outer_alg_t = c.read(Tag::SEQUENCE)?;
        let signature = c
            .bit_string()?
            .as_octets()
            .ok_or(Error::Format(formats_store::Error::SignatureInvalid))?;
        c.finish()?;

        let mut t = c.enter(&tbs_t)?;
        let (version, explicit_v1) = match t.explicit(0)? {
            Some(mut v) => {
                let n = v.u64()?;
                v.finish()?;
                // DER: v1 (the default) must not be encoded; tolerated as OpenSSL
                // does, but the value must be v1–v3.
                (n, n == 0)
            }
            None => (0, false),
        };
        if version > 2 {
            return Err(Error::InvalidVersion);
        }
        // Strict DER: minimal INTEGER (OpenSSL also refuses the padding,
        // `ASN1_R_ILLEGAL_PADDING`); sign and length are not judged.
        let serial = t.integer()?.as_bytes();
        let inner_alg_t = t.read(Tag::SEQUENCE)?;
        if inner_alg_t.raw != outer_alg_t.raw {
            return Err(Error::SignatureAlgorithmMismatch);
        }
        let issuer = Name::read(&mut t)?;
        let mut validity = t.sequence()?;
        let nb = validity.read_tlv()?;
        let na = validity.read_tlv()?;
        let not_before = Time::from_tlv(&nb)?;
        let not_after = Time::from_tlv(&na)?;
        validity.finish()?;
        let subject = Name::read(&mut t)?;
        let spki = t.read(Tag::SEQUENCE)?.raw;
        let issuer_uid = t
            .read_optional(Tag::context(1, false))?
            .map(|u| u.as_bit_string().map(|b| b.raw_bytes()))
            .transpose()?;
        let subject_uid = t
            .read_optional(Tag::context(2, false))?
            .map(|u| u.as_bit_string().map(|b| b.raw_bytes()))
            .transpose()?;
        let mut extensions: Vec<Extension<'a>> = Vec::new();
        if let Some(mut e) = t.explicit(3)? {
            let mut list = e.sequence()?;
            e.finish()?;
            while !list.is_empty() {
                let ext = Extension::read(&mut list)?;
                if extensions.iter().any(|x| x.oid == ext.oid) {
                    return Err(Error::DuplicateExtension);
                }
                extensions.push(ext);
            }
            if extensions.is_empty() {
                return Err(Error::InvalidExtension);
            }
        }
        t.finish()?;
        if (!extensions.is_empty() && version != 2)
            || ((issuer_uid.is_some() || subject_uid.is_some()) && version == 0)
        {
            return Err(Error::InvalidVersion);
        }
        let mut ar = Reader::new(outer_alg_t.raw);
        let signature_algorithm = AlgorithmIdentifier::read(&mut ar)?;
        Ok(Self {
            der,
            tbs: tbs_t.raw,
            version,
            explicit_v1,
            serial,
            signature_algorithm,
            issuer,
            not_before,
            not_after,
            not_before_der: nb.raw,
            not_after_der: na.raw,
            subject,
            spki,
            issuer_uid,
            subject_uid,
            extensions,
            signature,
        })
    }

    /// Serial number in uppercase hex, like `x509 -serial`
    /// (`i2a_ASN1_INTEGER`: magnitude without sign byte, `-` if negative,
    /// `00` for zero).
    #[must_use]
    pub fn serial_hex(&self) -> String {
        integer_hex(self.serial)
    }

    /// Subject public key.
    ///
    /// # Errors
    ///
    /// Invalid key or unsupported family.
    pub fn public_key(&self) -> Result<PublicKey, Error> {
        Ok(PublicKey::from_der(self.spki)?)
    }

    /// Verifies the certificate signature with `issuer_key`.
    ///
    /// # Errors
    ///
    /// `SignatureInvalid`; algorithm unknown or inconsistent with the key;
    /// `Prohibited` (SHA-1, MD5).
    pub fn verify_signature(&self, issuer_key: &PublicKey) -> Result<(), Error> {
        verify_signed(
            &self.signature_algorithm,
            self.tbs,
            self.signature,
            issuer_key,
        )
    }

    /// True if issuer and subject are identical (byte-equal encodings; path
    /// validation compares the canonical forms of RFC 5280 §7.1 itself).
    #[must_use]
    pub fn is_self_issued(&self) -> bool {
        self.issuer.raw == self.subject.raw
    }

    /// Fingerprint of the whole certificate (`x509 -fingerprint`).
    ///
    /// # Errors
    ///
    /// Unsupported digest.
    pub fn fingerprint(&self, md: DigestAlgorithm) -> Result<Vec<u8>, Error> {
        Ok(signature::digest(md, &[self.der])?)
    }

    /// SHA-1 fingerprint of the whole certificate (`x509 -fingerprint -sha1`):
    /// display and compatibility only, never a trust decision
    /// (`docs/specs/decisions.md` §1.11, case 4).
    #[must_use]
    pub fn fingerprint_sha1(&self) -> [u8; 20] {
        // SHA-1: exception §1.11, case 4.
        sha1_identifier(Sha1Use::Fingerprint, &[self.der])
    }

    /// Extension of type `oid`.
    #[must_use]
    pub fn extension(&self, oid: Oid) -> Option<&Extension<'a>> {
        self.extensions.iter().find(|e| e.oid == oid)
    }

    /// Unsupported critical extensions (RFC 5280 §4.2).
    pub fn unsupported_critical_extensions(&self) -> impl Iterator<Item = &Extension<'a>> {
        self.extensions
            .iter()
            .filter(|e| e.critical && !extension::is_supported(e.oid))
    }

    /// `basicConstraints`.
    ///
    /// # Errors
    ///
    /// Malformed extension.
    pub fn basic_constraints(&self) -> Result<Option<BasicConstraints>, Error> {
        self.extension(oids::BASIC_CONSTRAINTS)
            .map(|e| BasicConstraints::parse(e.value))
            .transpose()
    }

    /// `keyUsage`.
    ///
    /// # Errors
    ///
    /// Malformed extension.
    pub fn key_usage(&self) -> Result<Option<KeyUsage>, Error> {
        self.extension(oids::KEY_USAGE)
            .map(|e| KeyUsage::parse(e.value))
            .transpose()
    }

    /// `subjectAltName`.
    ///
    /// # Errors
    ///
    /// Malformed extension.
    pub fn subject_alt_names(&self) -> Result<Option<Vec<GeneralName<'a>>>, Error> {
        self.extension(oids::SUBJECT_ALT_NAME)
            .map(|e| parse_general_names(e.value))
            .transpose()
    }

    /// `subjectKeyIdentifier`.
    ///
    /// # Errors
    ///
    /// Malformed extension.
    pub fn subject_key_id(&self) -> Result<Option<&'a [u8]>, Error> {
        self.extension(oids::SUBJECT_KEY_ID)
            .map(|e| extension::subject_key_id(e.value))
            .transpose()
    }

    /// `authorityKeyIdentifier`.
    ///
    /// # Errors
    ///
    /// Malformed extension.
    pub fn authority_key_id(&self) -> Result<Option<extension::AuthorityKeyId<'a>>, Error> {
        self.extension(oids::AUTHORITY_KEY_ID)
            .map(|e| extension::AuthorityKeyId::parse(e.value))
            .transpose()
    }

    /// `extKeyUsage`.
    ///
    /// # Errors
    ///
    /// Malformed extension.
    pub fn ext_key_usage(
        &self,
    ) -> Result<Option<Vec<formats_store::oid::ObjectIdentifier<'a>>>, Error> {
        self.extension(oids::EXT_KEY_USAGE)
            .map(|e| extension::ext_key_usage(e.value))
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An explicit v1 (`[0] { INTEGER 0 }`, not DER) is tolerated and
    /// reported, so that the C ABI re-encodes the bytes read (fuzzing
    /// regression, compat-d2i-x509).
    #[test]
    fn explicit_v1_reported() {
        const CERT: [u8; 145] = [
            0x30, 0x81, 0x8E, 0x30, 0x7C, 0xA0, 0x03, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01, 0x30,
            0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02, 0x30, 0x0C, 0x31,
            0x0A, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x01, 0x61, 0x30, 0x1E, 0x17,
            0x0D, 0x32, 0x35, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5A,
            0x17, 0x0D, 0x33, 0x35, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30,
            0x5A, 0x30, 0x0C, 0x31, 0x0A, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x01,
            0x61, 0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03,
            0x02, 0x03, 0x02, 0x00, 0x01,
        ];
        let c = Certificate::parse(&CERT).unwrap();
        assert_eq!(c.version, 0);
        assert!(c.explicit_v1);
        // Same certificate in DER: field absent.
        let mut der = CERT.to_vec();
        der.drain(5..10);
        if let Some(l) = der.get_mut(2) {
            *l -= 5;
        }
        if let Some(l) = der.get_mut(4) {
            *l -= 5;
        }
        let c = Certificate::parse(&der).unwrap();
        assert_eq!(c.version, 0);
        assert!(!c.explicit_v1);
        // Non-minimal serial (`02 02 00 01`): rejected (fuzzing regression,
        // compat-d2i-x509: it was kept as read, then re-encoded differently).
        let mut padded = der.clone();
        padded.splice(5..8, [0x02, 0x02, 0x00, 0x01]);
        if let Some(l) = padded.get_mut(2) {
            *l += 1;
        }
        if let Some(l) = padded.get_mut(4) {
            *l += 1;
        }
        assert!(Certificate::parse(&padded).is_err());
        let mut minimal = padded;
        minimal.splice(5..9, [0x02, 0x02, 0x00, 0x81]);
        assert_eq!(Certificate::parse(&minimal).unwrap().serial, [0x00, 0x81]);
    }
}
