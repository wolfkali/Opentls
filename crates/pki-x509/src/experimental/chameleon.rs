//! Chameleon (paired) certificates, **experimental** (decisions.md §1.35),
//! pinned to `draft-bonnell-lamps-chameleon-certs-07` (C. Bonnell, J. Gray,
//! D. Hook, T. Okubo, M. Ounsworth; expired 21 April 2026, the latest
//! revision published).
//!
//! A base certificate carries a Delta Certificate Descriptor (DCD)
//! extension describing how a second, paired certificate (the delta
//! certificate) differs from it; a relying party rebuilds the delta
//! certificate byte for byte and verifies its signature.
//!
//! ```text
//! id-ce-deltaCertificateDescriptor ::= { 2 16 840 1 114027 80 6 1 }  -- temporary OID
//! DeltaCertificateDescriptor ::= SEQUENCE {
//!   serialNumber          CertificateSerialNumber,
//!   signature             [0] EXPLICIT AlgorithmIdentifier OPTIONAL,
//!   issuer                [1] EXPLICIT Name OPTIONAL,
//!   validity              [2] EXPLICIT Validity OPTIONAL,
//!   subject               [3] EXPLICIT Name OPTIONAL,
//!   subjectPublicKeyInfo  SubjectPublicKeyInfo,
//!   extensions            [4] EXPLICIT Extensions OPTIONAL,
//!   signatureValue        BIT STRING }
//! ```
//!
//! ## Rules enforced (draft §4.1, §4.3)
//!
//! - An optional field present with the same DER as the base certificate is
//!   refused (it MUST be absent); the delta SubjectPublicKeyInfo must differ
//!   from the base one.
//! - Each extension of the descriptor must exist in the base certificate,
//!   differ from it (criticality or value), not be the DCD itself, and the
//!   list follows the base (= delta) order; extensions cannot be added or
//!   removed.
//! - The base certificate holds exactly one DCD; the rebuilt delta
//!   certificate must parse, and holds no DCD.
//! - Certificates are read in strict DER (the private `raw` module).
//!
//! Paired certificate requests (§5): [`sign_paired_request`] adds the
//! `deltaCertificateRequest` and `deltaCertificateRequestSignature`
//! attributes to a PKCS#10 request (delta key signature first, base key
//! last); [`verify_paired_request`] checks both signatures (§5.2). The
//! draft gives no CSR example, so these are checked by round trips only.
//! The DCD and attribute OIDs are the draft's temporary Entrust arc and
//! will change if the draft progresses.
//!
//! Reconstruction does not judge trust: the draft (§6) requires full path
//! validation of whichever certificate is used.
//!
//! Validation: module tests (issuance round trips, refusals);
//! `tests/chameleon_draft07.rs` (the draft's Appendix B examples rebuilt
//! byte for byte, ML-DSA-65 signatures verified).

use core::fmt;

#[cfg(test)]
use formats_store::der::Time;
use formats_store::der::{self, Reader, Tag};
use formats_store::key::{PrivateKey, PublicKey};
use formats_store::oid::Oid;
use formats_store::signature::SignatureAlgorithm;

use super::raw::{RawCert, RawExtension};
use crate::issue::CertBuilder;
use crate::ocsp::OwnedExtension;
use crate::{Error, X509};

/// `id-ce-deltaCertificateDescriptor` (draft-07 §4.1, temporary OID).
pub const ID_CE_DELTA_CERTIFICATE_DESCRIPTOR: Oid = Oid::from_dotted("2.16.840.1.114027.80.6.1");

/// Reason a descriptor, base or delta certificate is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DeltaError {
    /// The base certificate has no DCD extension.
    NotBaseCertificate,
    /// Malformed DCD or paired request attribute (DER, empty extension
    /// list, trailing data, missing companion attribute, several values).
    Malformed,
    /// An optional DCD field repeats the base certificate value.
    RedundantField,
    /// The delta and base certificates certify the same key.
    SameKey,
    /// A DCD extension is absent from the base certificate, repeats its
    /// value, is the DCD itself, or breaks the base order.
    InvalidExtension,
    /// A certificate request carries neither paired request attribute.
    NotPairedRequest,
    /// Issuance: the base and delta certificates do not have the same
    /// extension types in the same order, the delta certificate has unique
    /// identifiers, is not v3 or carries a DCD.
    Unpairable,
    /// The rebuilt delta certificate differs from the one issued (issuance
    /// self-check).
    Mismatch,
}

impl fmt::Display for DeltaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotBaseCertificate => "no delta certificate descriptor",
            Self::Malformed => "malformed delta certificate descriptor or request attribute",
            Self::RedundantField => "descriptor field equal to the base certificate",
            Self::SameKey => "base and delta certificates certify the same key",
            Self::InvalidExtension => "invalid descriptor extension",
            Self::NotPairedRequest => "no delta certificate request attribute",
            Self::Unpairable => "certificates cannot be paired",
            Self::Mismatch => "rebuilt delta certificate differs",
        })
    }
}

impl From<DeltaError> for Error {
    fn from(e: DeltaError) -> Self {
        Self::DeltaCertificate(e)
    }
}

/// Parsed DCD (views into the extension value).
#[derive(Clone, Debug)]
pub struct DeltaCertificateDescriptor<'a> {
    /// `serialNumber` INTEGER element.
    pub serial: &'a [u8],
    /// `signature` AlgorithmIdentifier element.
    pub signature: Option<&'a [u8]>,
    /// `issuer` Name element.
    pub issuer: Option<&'a [u8]>,
    /// `validity` element.
    pub validity: Option<&'a [u8]>,
    /// `subject` Name element.
    pub subject: Option<&'a [u8]>,
    /// `subjectPublicKeyInfo` element.
    pub spki: &'a [u8],
    /// Extensions (full `Extension` elements), in order.
    pub extensions: Option<Vec<&'a [u8]>>,
    /// `signatureValue` BIT STRING element.
    pub signature_value: &'a [u8],
}

/// Reads `[n] EXPLICIT` holding one SEQUENCE and returns that SEQUENCE.
fn explicit_sequence<'a>(r: &mut Reader<'a>, n: u8) -> Result<Option<&'a [u8]>, Error> {
    match r.explicit(n)? {
        Some(mut inner) => {
            let t = inner.read(Tag::SEQUENCE)?;
            inner.finish()?;
            Ok(Some(t.raw))
        }
        None => Ok(None),
    }
}

impl<'a> DeltaCertificateDescriptor<'a> {
    /// Parses the extension value (strict DER, nothing after it). Structure
    /// only: rules relative to the base certificate are checked by
    /// [`reconstruct_delta`].
    ///
    /// # Errors
    ///
    /// [`DeltaError::Malformed`].
    pub fn parse(value: &'a [u8]) -> Result<Self, Error> {
        Self::parse_inner(value).map_err(|_| DeltaError::Malformed.into())
    }

    /// [`DeltaCertificateDescriptor::parse`] with the underlying errors.
    fn parse_inner(value: &'a [u8]) -> Result<Self, Error> {
        let mut top = Reader::new(value);
        let mut s = top.sequence()?;
        top.finish()?;
        let serial_t = s.read(Tag::INTEGER)?;
        serial_t.as_integer()?;
        let signature = explicit_sequence(&mut s, 0)?;
        let issuer = explicit_sequence(&mut s, 1)?;
        let validity = explicit_sequence(&mut s, 2)?;
        let subject = explicit_sequence(&mut s, 3)?;
        let spki_t = s.read(Tag::SEQUENCE)?;
        formats_store::spki::SubjectPublicKeyInfo::parse(spki_t.raw)?;
        let extensions = match s.explicit(4)? {
            Some(mut inner) => {
                let list = RawExtension::read_list(&mut inner)?;
                inner.finish()?;
                Some(list.iter().map(|e| e.raw).collect())
            }
            None => None,
        };
        let sv = s.read(Tag::BIT_STRING)?;
        sv.as_bit_string()?;
        s.finish()?;
        Ok(Self {
            serial: serial_t.raw,
            signature,
            issuer,
            validity,
            subject,
            spki: spki_t.raw,
            extensions,
            signature_value: sv.raw,
        })
    }

    /// Encodes the descriptor.
    ///
    /// # Errors
    ///
    /// Encoding error.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut body = Vec::new();
        body.extend_from_slice(self.serial);
        for (n, field) in [
            (0, self.signature),
            (1, self.issuer),
            (2, self.validity),
            (3, self.subject),
        ] {
            if let Some(f) = field {
                body.extend_from_slice(&crate::encode_tlv(Tag::context(n, true), f)?);
            }
        }
        body.extend_from_slice(self.spki);
        if let Some(exts) = &self.extensions {
            let seq = crate::encode_tlv(Tag::SEQUENCE, &exts.concat())?;
            body.extend_from_slice(&crate::encode_tlv(Tag::context(4, true), &seq)?);
        }
        body.extend_from_slice(self.signature_value);
        crate::encode_tlv(Tag::SEQUENCE, &body)
    }
}

/// DCD extension of a parsed base certificate.
fn find_dcd<'a>(base: &RawCert<'a>) -> Result<(usize, RawExtension<'a>), Error> {
    base.tbs
        .extensions
        .iter()
        .enumerate()
        .find(|(_, e)| e.oid == ID_CE_DELTA_CERTIFICATE_DESCRIPTOR)
        .map(|(i, e)| (i, *e))
        .ok_or_else(|| DeltaError::NotBaseCertificate.into())
}

/// `Some(field)` if it differs from `base`; an equal field is refused.
fn differing<'a>(field: Option<&'a [u8]>, base: &'a [u8]) -> Result<&'a [u8], Error> {
    match field {
        Some(f) if f == base => Err(DeltaError::RedundantField.into()),
        Some(f) => Ok(f),
        None => Ok(base),
    }
}

/// True if `der` carries a DCD extension.
///
/// # Errors
///
/// Unparseable certificate.
pub fn is_base_certificate(der: &[u8]) -> Result<bool, Error> {
    let raw = RawCert::parse(der)?;
    Ok(find_dcd(&raw).is_ok())
}

/// Rebuilds the delta certificate from a base certificate (draft-07 §4.3),
/// enforcing the §4.1 rules.
///
/// # Errors
///
/// [`Error::DeltaCertificate`] for a missing or invalid descriptor; parse
/// errors of the base or of the rebuilt certificate.
pub fn reconstruct_delta(base_der: &[u8]) -> Result<X509, Error> {
    let base = RawCert::parse(base_der)?;
    let (dcd_pos, dcd_ext) = find_dcd(&base)?;
    let dcd = DeltaCertificateDescriptor::parse(dcd_ext.value)?;
    let t = &base.tbs;

    // Steps 2 to 7.
    let signature = differing(dcd.signature, t.signature)?;
    let issuer = differing(dcd.issuer, t.issuer)?;
    let validity = differing(dcd.validity, t.validity)?;
    let subject = differing(dcd.subject, t.subject)?;
    if dcd.spki == t.spki {
        return Err(DeltaError::SameKey.into());
    }

    // Step 8: the base extensions without the DCD, each optionally replaced.
    let mut exts: Vec<&[u8]> = t
        .extensions
        .iter()
        .enumerate()
        .filter(|&(i, _)| i != dcd_pos)
        .map(|(_, e)| e.raw)
        .collect();
    if let Some(list) = &dcd.extensions {
        let mut last_pos: Option<usize> = None;
        for &raw in list {
            let mut r = Reader::new(raw);
            let e = RawExtension::read(&mut r)?;
            if e.oid == ID_CE_DELTA_CERTIFICATE_DESCRIPTOR {
                return Err(DeltaError::InvalidExtension.into());
            }
            let pos = t
                .extensions
                .iter()
                .filter(|b| b.oid != ID_CE_DELTA_CERTIFICATE_DESCRIPTOR)
                .position(|b| b.oid == e.oid)
                .ok_or(DeltaError::InvalidExtension)?;
            if last_pos.is_some_and(|p| p >= pos) {
                return Err(DeltaError::InvalidExtension.into());
            }
            last_pos = Some(pos);
            let slot = exts.get_mut(pos).ok_or(DeltaError::InvalidExtension)?;
            if *slot == raw {
                return Err(DeltaError::InvalidExtension.into());
            }
            *slot = raw;
        }
    }

    let mut body = Vec::new();
    if let Some(v) = t.version {
        body.extend_from_slice(v);
    }
    body.extend_from_slice(dcd.serial);
    body.extend_from_slice(signature);
    body.extend_from_slice(issuer);
    body.extend_from_slice(validity);
    body.extend_from_slice(subject);
    body.extend_from_slice(dcd.spki);
    for uid in [t.issuer_uid, t.subject_uid].into_iter().flatten() {
        body.extend_from_slice(uid);
    }
    if !exts.is_empty() {
        let seq = crate::encode_tlv(Tag::SEQUENCE, &exts.concat())?;
        body.extend_from_slice(&crate::encode_tlv(Tag::context(3, true), &seq)?);
    }
    let tbs = crate::encode_tlv(Tag::SEQUENCE, &body)?;
    // Step 3 also replaces the outer signatureAlgorithm; step 9 the value.
    let cert = crate::encode_tlv(
        Tag::SEQUENCE,
        &[tbs.as_slice(), signature, dcd.signature_value].concat(),
    )?;
    let delta = X509::from_der(cert)?;
    // The rebuilt certificate must itself be strict DER.
    RawCert::parse(delta.der())?;
    Ok(delta)
}

/// Rebuilds the delta certificate of `base` and verifies both signatures:
/// the base with `base_issuer_key`, the delta with `delta_issuer_key`.
/// Returns the delta certificate. Path validation remains required
/// (draft-07 §6).
///
/// # Errors
///
/// As [`reconstruct_delta`]; signature errors.
pub fn verify_paired(
    base: &X509,
    base_issuer_key: &PublicKey,
    delta_issuer_key: &PublicKey,
) -> Result<X509, Error> {
    base.cert()?.verify_signature(base_issuer_key)?;
    let delta = reconstruct_delta(base.der())?;
    delta.cert()?.verify_signature(delta_issuer_key)?;
    Ok(delta)
}

/// Builds the DCD extension describing `delta` relative to the base
/// `TBSCertificate` fields of `builder` signed with algorithm `alg_der`
/// (draft-07 §4.2).
///
/// # Errors
///
/// [`DeltaError::Unpairable`], [`DeltaError::SameKey`]; parse errors.
pub fn descriptor_for(
    builder: &CertBuilder,
    alg_der: &[u8],
    delta: &X509,
) -> Result<OwnedExtension, Error> {
    let d = RawCert::parse(delta.der())?;
    let dt = &d.tbs;
    if builder.force_v1
        || d.cert.version != 2
        || dt.issuer_uid.is_some()
        || dt.subject_uid.is_some()
        || dt
            .extensions
            .iter()
            .any(|e| e.oid == ID_CE_DELTA_CERTIFICATE_DESCRIPTOR)
        || builder
            .extensions
            .iter()
            .any(|e| e.oid == ID_CE_DELTA_CERTIFICATE_DESCRIPTOR.as_bytes())
    {
        return Err(DeltaError::Unpairable.into());
    }
    // Same extension types in the same order (none can be added or removed,
    // and the base keeps the delta order).
    if builder.extensions.len() != dt.extensions.len()
        || builder
            .extensions
            .iter()
            .zip(&dt.extensions)
            .any(|(b, e)| b.oid != e.oid.as_bytes())
    {
        return Err(DeltaError::Unpairable.into());
    }
    if builder.spki == dt.spki {
        return Err(DeltaError::SameKey.into());
    }
    let validity = crate::encode_tlv(
        Tag::SEQUENCE,
        &[
            der::to_vec(&builder.not_before.encode_rfc5280())?,
            der::to_vec(&builder.not_after.encode_rfc5280())?,
        ]
        .concat(),
    )?;
    let changed = |field: &'_ [u8], base: &[u8]| (field != base).then_some(());
    let mut ext_list: Vec<&[u8]> = Vec::new();
    for (b, e) in builder.extensions.iter().zip(&dt.extensions) {
        if b.critical != e.critical || b.value != e.value {
            ext_list.push(e.raw);
        }
    }
    let dcd = DeltaCertificateDescriptor {
        serial: dt.serial.raw,
        signature: changed(dt.signature, alg_der).map(|()| dt.signature),
        issuer: changed(dt.issuer, &builder.issuer).map(|()| dt.issuer),
        validity: changed(dt.validity, &validity).map(|()| dt.validity),
        subject: changed(dt.subject, &builder.subject).map(|()| dt.subject),
        spki: dt.spki,
        extensions: (!ext_list.is_empty()).then_some(ext_list),
        signature_value: d.signature_value,
    };
    Ok(OwnedExtension {
        oid: ID_CE_DELTA_CERTIFICATE_DESCRIPTOR.as_bytes().to_vec(),
        critical: false,
        value: dcd.encode()?,
    })
}

/// Issues a base certificate from `builder` embedding the already issued
/// `delta` certificate (draft-07 §4.2): the DCD extension (non-critical) is
/// appended last, the certificate signed with `key`, then the delta
/// certificate is rebuilt from the result and compared byte for byte.
///
/// # Errors
///
/// As [`descriptor_for`] and [`CertBuilder::sign`];
/// [`DeltaError::Mismatch`] if the self-check fails.
pub fn issue_base(
    builder: &CertBuilder,
    key: &PrivateKey,
    alg: Option<&SignatureAlgorithm>,
    delta: &X509,
) -> Result<X509, Error> {
    let alg = match alg {
        Some(a) => *a,
        None => SignatureAlgorithm::default_for(&key.public_key())?,
    };
    let dcd = descriptor_for(builder, &alg.to_der()?, delta)?;
    let mut b = builder.clone();
    b.extensions.push(dcd);
    let base = b.sign(key, Some(&alg))?;
    if reconstruct_delta(base.der())?.der() != delta.der() {
        return Err(DeltaError::Mismatch.into());
    }
    Ok(base)
}

// ---------------------------------------------------------------------------
// Paired certificate requests (draft-07 §5)
// ---------------------------------------------------------------------------

/// `id-at-deltaCertificateRequest` (draft-07 §5, Appendix A; temporary OID).
pub const ID_AT_DELTA_CERTIFICATE_REQUEST: Oid = Oid::from_dotted("2.16.840.1.114027.80.6.2");
/// `id-at-deltaCertificateRequestSignature` (draft-07 §5, Appendix A;
/// temporary OID).
pub const ID_AT_DELTA_CERTIFICATE_REQUEST_SIGNATURE: Oid =
    Oid::from_dotted("2.16.840.1.114027.80.6.3");

/// Parsed `DeltaCertificateRequestValue` (views into the attribute value).
///
/// ```text
/// DeltaCertificateRequestValue ::= SEQUENCE {
///   subject                [0] EXPLICIT Name OPTIONAL,
///   subjectPKInfo          SubjectPublicKeyInfo,
///   extensions             [1] EXPLICIT Extensions OPTIONAL,
///   signatureAlgorithm     [2] EXPLICIT AlgorithmIdentifier OPTIONAL }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeltaCertificateRequest<'a> {
    /// `subject` Name element (absent: the base request subject).
    pub subject: Option<&'a [u8]>,
    /// `subjectPKInfo` element.
    pub spki: &'a [u8],
    /// Requested extensions (full `Extension` elements), in order (absent:
    /// the base request extensions).
    pub extensions: Option<Vec<&'a [u8]>>,
    /// `signatureAlgorithm` element (absent: the base request algorithm).
    pub signature_algorithm: Option<&'a [u8]>,
}

impl<'a> DeltaCertificateRequest<'a> {
    /// Parses the attribute value (strict DER, nothing after it).
    ///
    /// # Errors
    ///
    /// [`DeltaError::Malformed`].
    pub fn parse(value: &'a [u8]) -> Result<Self, Error> {
        Self::parse_inner(value).map_err(|_| DeltaError::Malformed.into())
    }

    /// [`DeltaCertificateRequest::parse`] with the underlying errors.
    fn parse_inner(value: &'a [u8]) -> Result<Self, Error> {
        let mut top = Reader::new(value);
        let mut s = top.sequence()?;
        top.finish()?;
        let subject = explicit_sequence(&mut s, 0)?;
        if let Some(n) = subject {
            crate::name::Name::parse(n)?;
        }
        let spki_t = s.read(Tag::SEQUENCE)?;
        formats_store::spki::SubjectPublicKeyInfo::parse(spki_t.raw)?;
        let extensions = match s.explicit(1)? {
            Some(mut inner) => {
                let list = RawExtension::read_list(&mut inner)?;
                inner.finish()?;
                Some(list.iter().map(|e| e.raw).collect())
            }
            None => None,
        };
        let signature_algorithm = explicit_sequence(&mut s, 2)?;
        if let Some(a) = signature_algorithm {
            let mut r = Reader::new(a);
            formats_store::spki::AlgorithmIdentifier::read(&mut r)?;
            r.finish()?;
        }
        s.finish()?;
        Ok(Self {
            subject,
            spki: spki_t.raw,
            extensions,
            signature_algorithm,
        })
    }

    /// Encodes the attribute value.
    ///
    /// # Errors
    ///
    /// Encoding error.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut body = Vec::new();
        if let Some(n) = self.subject {
            body.extend_from_slice(&crate::encode_tlv(Tag::context(0, true), n)?);
        }
        body.extend_from_slice(self.spki);
        if let Some(exts) = &self.extensions {
            let seq = crate::encode_tlv(Tag::SEQUENCE, &exts.concat())?;
            body.extend_from_slice(&crate::encode_tlv(Tag::context(1, true), &seq)?);
        }
        if let Some(a) = self.signature_algorithm {
            body.extend_from_slice(&crate::encode_tlv(Tag::context(2, true), a)?);
        }
        crate::encode_tlv(Tag::SEQUENCE, &body)
    }
}

/// The delta half of a paired certificate request.
pub struct DeltaRequestParams<'a> {
    /// Delta subject (DER `Name`); `None` or equal to the base subject: the
    /// field is left out.
    pub subject: Option<Vec<u8>>,
    /// Delta private key (signs the delta request signature attribute).
    pub key: &'a PrivateKey,
    /// Delta signature algorithm (the key's default if `None`); left out of
    /// the attribute when equal to the base algorithm.
    pub algorithm: Option<SignatureAlgorithm>,
    /// Delta requested extensions; an empty list leaves the field out (the
    /// base request extensions then apply).
    pub extensions: Vec<OwnedExtension>,
}

impl fmt::Debug for DeltaRequestParams<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeltaRequestParams")
            .field("subject", &self.subject)
            .field("algorithm", &self.algorithm)
            .field("extensions", &self.extensions.len())
            .finish_non_exhaustive()
    }
}

/// `SEQUENCE { OID, SET { value } }` attribute encoding.
fn attribute(oid: &Oid, value: &[u8]) -> Result<Vec<u8>, Error> {
    let mut a = crate::encode_tlv(Tag::OID, oid.as_bytes())?;
    a.extend_from_slice(&crate::encode_tlv(Tag::SET, value)?);
    crate::encode_tlv(Tag::SEQUENCE, &a)
}

/// Signs a paired certificate request (draft-07 §5.1): one PKCS#10 request
/// for the base certificate (`base`, `base_key`, `base_extensions`) that
/// also carries the `deltaCertificateRequest` attribute for the delta
/// certificate and the `deltaCertificateRequestSignature` attribute, the
/// delta key's signature over the request info before that attribute is
/// added. The base key signs last, over all attributes.
///
/// # Errors
///
/// [`DeltaError::SameKey`] if both keys are the same; as
/// [`crate::csr::RequestBuilder::sign_with_extensions`] for either key.
pub fn sign_paired_request(
    base: &crate::csr::RequestBuilder,
    base_key: &PrivateKey,
    base_alg: Option<&SignatureAlgorithm>,
    base_extensions: &[OwnedExtension],
    delta: &DeltaRequestParams<'_>,
) -> Result<crate::csr::Csr, Error> {
    use crate::csr::{
        encode_owned_extensions, encode_request_info, extension_request_attribute,
        resolve_algorithm, sign_request_info,
    };
    crate::name::Name::parse(&base.subject)?;
    let base_alg = resolve_algorithm(base_key, base_alg)?;
    let delta_alg = resolve_algorithm(delta.key, delta.algorithm.as_ref())?;
    let base_spki = base_key.public_key().to_der()?;
    let delta_spki = delta.key.public_key().to_der()?;
    if base_spki == delta_spki {
        return Err(DeltaError::SameKey.into());
    }
    let delta_subject = match &delta.subject {
        Some(n) => {
            crate::name::Name::parse(n)?;
            (*n != base.subject).then_some(n.as_slice())
        }
        None => None,
    };
    let ext_list = if delta.extensions.is_empty() {
        None
    } else {
        Some(encode_owned_extensions(&delta.extensions)?)
    };
    let mut ext_elements: Option<Vec<&[u8]>> = None;
    if let Some(list) = &ext_list {
        let mut r = Reader::new(list);
        let mut seq = r.sequence()?;
        let mut v = Vec::new();
        while !seq.is_empty() {
            v.push(seq.read(Tag::SEQUENCE)?.raw);
        }
        ext_elements = Some(v);
    }
    let base_alg_der = base_alg.to_der()?;
    let delta_alg_der = delta_alg.to_der()?;
    let request = DeltaCertificateRequest {
        subject: delta_subject,
        spki: &delta_spki,
        extensions: ext_elements,
        signature_algorithm: (delta_alg_der != base_alg_der).then_some(delta_alg_der.as_slice()),
    };
    let mut attrs: Vec<Vec<u8>> = extension_request_attribute(base_extensions)?
        .into_iter()
        .collect();
    attrs.push(attribute(
        &ID_AT_DELTA_CERTIFICATE_REQUEST,
        &request.encode()?,
    )?);
    // §5.1 steps 1-4: the delta key signs the request info without the
    // signature attribute.
    let info = encode_request_info(&base.subject, &base_spki, &attrs)?;
    let delta_sig = delta.key.sign(&delta_alg, &info)?;
    let bits = der::to_vec(&der::BitStringOctets(&delta_sig))?;
    attrs.push(attribute(
        &ID_AT_DELTA_CERTIFICATE_REQUEST_SIGNATURE,
        &bits,
    )?);
    // §5.1 steps 5-7: the base key signs the complete request info.
    let info = encode_request_info(&base.subject, &base_spki, &attrs)?;
    sign_request_info(info, base_key, &base_alg)
}

/// A paired certificate request whose two signatures verified
/// ([`verify_paired_request`]).
#[derive(Clone, Debug)]
pub struct PairedRequest<'a> {
    /// The request as a whole (base subject, key and extensions).
    pub base: crate::csr::CertificationRequest<'a>,
    /// The `deltaCertificateRequest` attribute.
    pub delta: DeltaCertificateRequest<'a>,
}

impl<'a> PairedRequest<'a> {
    /// Delta subject: the attribute's, else the base subject (Name DER).
    ///
    /// # Errors
    ///
    /// None in practice (both names were parsed).
    pub fn delta_subject(&self) -> Result<crate::name::Name<'a>, Error> {
        match self.delta.subject {
            Some(n) => crate::name::Name::parse(n),
            None => Ok(self.base.subject.clone()),
        }
    }

    /// Delta public key.
    ///
    /// # Errors
    ///
    /// Unsupported key family.
    pub fn delta_public_key(&self) -> Result<PublicKey, Error> {
        Ok(PublicKey::from_der(self.delta.spki)?)
    }

    /// Delta requested extensions: the attribute's, else the base request
    /// extensions. **To inspect, never to copy unchecked** (as
    /// [`crate::csr::CertificationRequest::extensions`]).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidExtension`] / [`Error::DuplicateExtension`].
    pub fn delta_extensions(&self) -> Result<Vec<crate::extension::Extension<'a>>, Error> {
        let Some(list) = &self.delta.extensions else {
            return Ok(self.base.extensions.clone());
        };
        let mut out: Vec<crate::extension::Extension<'a>> = Vec::new();
        for raw in list {
            let mut r = Reader::new(raw);
            let e = crate::extension::Extension::read(&mut r)?;
            if out.iter().any(|x| x.oid == e.oid) {
                return Err(Error::DuplicateExtension);
            }
            out.push(e);
        }
        Ok(out)
    }
}

/// Verifies a paired certificate request (draft-07 §5.2): the base
/// signature over the whole request, then the delta signature over the
/// request info without the `deltaCertificateRequestSignature` attribute,
/// with the delta key and the delta algorithm (else the base algorithm).
/// Proof of possession only: what the CA issues stays its own policy.
///
/// # Errors
///
/// [`DeltaError::NotPairedRequest`] if the request carries neither
/// attribute; [`DeltaError::Malformed`] if only one is present or either is
/// malformed (several values included); [`DeltaError::SameKey`]; signature
/// and key errors of either signature.
pub fn verify_paired_request(csr: &crate::csr::Csr) -> Result<PairedRequest<'_>, Error> {
    let req = csr.request()?;
    let find = |oid: &Oid| {
        req.attributes
            .iter()
            .find(|a| a.oid == *oid)
            .map(|a| a.values)
    };
    let (value, sig_set) = match (
        find(&ID_AT_DELTA_CERTIFICATE_REQUEST),
        find(&ID_AT_DELTA_CERTIFICATE_REQUEST_SIGNATURE),
    ) {
        (None, None) => return Err(DeltaError::NotPairedRequest.into()),
        (Some(v), Some(s)) => (v, s),
        _ => return Err(DeltaError::Malformed.into()),
    };
    // SINGLE VALUE: each SET holds exactly one element.
    let delta = DeltaCertificateRequest::parse(value)?;
    let delta_sig = single_bit_string(sig_set).map_err(|_| Error::from(DeltaError::Malformed))?;
    if delta.spki == req.spki {
        return Err(DeltaError::SameKey.into());
    }
    req.verify_signature()?;
    let info = info_without(req.info, &ID_AT_DELTA_CERTIFICATE_REQUEST_SIGNATURE)?;
    let alg_storage;
    let alg = match delta.signature_algorithm {
        Some(a) => {
            let mut r = Reader::new(a);
            alg_storage = formats_store::spki::AlgorithmIdentifier::read(&mut r)?;
            &alg_storage
        }
        None => &req.signature_algorithm,
    };
    let delta_key = PublicKey::from_der(delta.spki)?;
    crate::certificate::verify_signed(alg, &info, delta_sig, &delta_key)?;
    Ok(PairedRequest { base: req, delta })
}

/// The single BIT STRING (whole octets) of a `SET` content.
fn single_bit_string(set: &[u8]) -> Result<&[u8], Error> {
    let mut r = Reader::new(set);
    let bits = r
        .bit_string()?
        .as_octets()
        .ok_or(Error::Format(formats_store::Error::SignatureInvalid))?;
    r.finish()?;
    Ok(bits)
}

/// Re-encodes a `CertificationRequestInfo` without the attribute `oid`
/// (draft-07 §5.2 step 3); every other element is copied byte for byte.
fn info_without(info: &[u8], oid: &Oid) -> Result<Vec<u8>, Error> {
    let mut top = Reader::new(info);
    let mut s = top.sequence()?;
    top.finish()?;
    let version = s.read(Tag::INTEGER)?.raw;
    let subject = s.read(Tag::SEQUENCE)?.raw;
    let spki = s.read(Tag::SEQUENCE)?.raw;
    let attrs_t = s.read(Tag::context(0, true))?;
    s.finish()?;
    let mut attrs = Reader::new(attrs_t.value);
    let mut kept = Vec::new();
    while !attrs.is_empty() {
        let a = attrs.read(Tag::SEQUENCE)?;
        if Reader::new(a.value).oid()? != *oid {
            kept.extend_from_slice(a.raw);
        }
    }
    let attrs_der = crate::encode_tlv(Tag::context(0, true), &kept)?;
    crate::encode_tlv(
        Tag::SEQUENCE,
        &[version, subject, spki, &attrs_der].concat(),
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;
    use crate::issue::Issuer;
    use crate::testpki::{CA, LEAF, cert, dn, key};
    use formats_store::key::KeySpec;

    /// Leaf extensions of the base certificate: same types and order as
    /// [`LEAF`], another subject alternative name.
    const BASE_LEAF: &[(&str, &str)] = &[
        ("basicConstraints", "CA:FALSE"),
        ("keyUsage", "critical,digitalSignature"),
        ("extendedKeyUsage", "serverAuth"),
        ("subjectAltName", "DNS:other.example"),
        ("authorityKeyIdentifier", "keyid"),
    ];

    /// Builder for a base certificate issued by `ca` for `spki`, with the
    /// validity of `delta` and the extensions `exts`.
    fn base_builder(ca: &X509, spki: Vec<u8>, delta: &X509, exts: &[(&str, &str)]) -> CertBuilder {
        let d = delta.cert().unwrap();
        let mut b = CertBuilder {
            serial: vec![0x42],
            issuer: ca.cert().unwrap().subject.raw.to_vec(),
            subject: d.subject.raw.to_vec(),
            not_before: d.not_before,
            not_after: d.not_after,
            spki,
            extensions: Vec::new(),
            force_v1: false,
        };
        let entries: Vec<(String, String)> = exts
            .iter()
            .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
            .collect();
        b.add_extensions(&entries, Issuer::Ca(ca)).unwrap();
        b
    }

    /// Same CA, two keys: the descriptor holds the serial, the key, the SAN
    /// and the signature; the pair verifies; tampering is detected.
    #[test]
    fn issue_and_verify_same_ca() {
        let rk = key();
        let root = cert("Root", &rk, None, CA, 1);
        let delta_key = key();
        let delta = cert("leaf.example", &delta_key, Some((&root, &rk)), LEAF, 7);
        let base_key = PrivateKey::generate(KeySpec::Ec(crypto_core::ec::EcCurve::P256)).unwrap();
        let b = base_builder(
            &root,
            base_key.public_key().to_der().unwrap(),
            &delta,
            BASE_LEAF,
        );
        let base = issue_base(&b, &rk, None, &delta).unwrap();

        let dcd_ext = base
            .cert()
            .unwrap()
            .extension(ID_CE_DELTA_CERTIFICATE_DESCRIPTOR)
            .cloned()
            .unwrap();
        assert!(!dcd_ext.critical);
        let dcd = DeltaCertificateDescriptor::parse(dcd_ext.value).unwrap();
        assert!(dcd.signature.is_none() && dcd.issuer.is_none());
        assert!(dcd.validity.is_none() && dcd.subject.is_none());
        assert_eq!(dcd.extensions.as_ref().map(Vec::len), Some(1));

        let root_key = rk.public_key();
        let rebuilt = verify_paired(&base, &root_key, &root_key).unwrap();
        assert_eq!(rebuilt.der(), delta.der());

        // Wrong issuer key for the delta certificate.
        assert!(verify_paired(&base, &root_key, &key().public_key()).is_err());
        // A damaged base signature is detected.
        let mut der = base.der().to_vec();
        let n = der.len();
        der[n - 1] ^= 1;
        let tampered = X509::from_der(der).unwrap();
        assert!(verify_paired(&tampered, &root_key, &root_key).is_err());
    }

    /// Two CAs and two validity periods: issuer, validity and signature
    /// algorithm (Ed25519 → ECDSA) go into the descriptor.
    #[test]
    fn issue_two_cas() {
        let (k1, k2) = (
            key(),
            PrivateKey::generate(KeySpec::Ec(crypto_core::ec::EcCurve::P256)).unwrap(),
        );
        let ca1 = cert("CA one", &k1, None, CA, 1);
        let ca2 = cert("CA two", &k2, None, CA, 2);
        let delta = cert("leaf.example", &key(), Some((&ca2, &k2)), LEAF, 9);
        let mut b = base_builder(&ca1, key().public_key().to_der().unwrap(), &delta, LEAF);
        b.not_after = Time::from_unix(b.not_after.unix() + 1).unwrap();
        let base = issue_base(&b, &k1, None, &delta).unwrap();
        let v = base
            .cert()
            .unwrap()
            .extension(ID_CE_DELTA_CERTIFICATE_DESCRIPTOR)
            .unwrap()
            .value
            .to_vec();
        let dcd = DeltaCertificateDescriptor::parse(&v).unwrap();
        assert!(dcd.signature.is_some() && dcd.issuer.is_some() && dcd.validity.is_some());
        // The AKI differs (other CA key): one extension.
        assert_eq!(dcd.extensions.as_ref().map(Vec::len), Some(1));
        let rebuilt = verify_paired(&base, &k1.public_key(), &k2.public_key()).unwrap();
        assert_eq!(rebuilt.der(), delta.der());
    }

    /// Unpairable inputs are refused at issuance.
    #[test]
    fn issue_refusals() {
        let rk = key();
        let root = cert("Root", &rk, None, CA, 1);
        let dk = key();
        let delta = cert("leaf.example", &dk, Some((&root, &rk)), LEAF, 7);
        let spki = key().public_key().to_der().unwrap();

        // An extension the delta certificate does not have.
        let mut extra = BASE_LEAF.to_vec();
        extra.push(("subjectKeyIdentifier", "hash"));
        let b = base_builder(&root, spki.clone(), &delta, &extra);
        assert_eq!(
            issue_base(&b, &rk, None, &delta).unwrap_err(),
            Error::DeltaCertificate(DeltaError::Unpairable)
        );
        // Same types, other order.
        let mut swapped = BASE_LEAF.to_vec();
        swapped.swap(0, 1);
        let b = base_builder(&root, spki, &delta, &swapped);
        assert_eq!(
            issue_base(&b, &rk, None, &delta).unwrap_err(),
            Error::DeltaCertificate(DeltaError::Unpairable)
        );
        // Same key.
        let b = base_builder(&root, dk.public_key().to_der().unwrap(), &delta, BASE_LEAF);
        assert_eq!(
            issue_base(&b, &rk, None, &delta).unwrap_err(),
            Error::DeltaCertificate(DeltaError::SameKey)
        );
        // A base certificate cannot serve as a delta certificate.
        let b = base_builder(
            &root,
            key().public_key().to_der().unwrap(),
            &delta,
            BASE_LEAF,
        );
        let base = issue_base(&b, &rk, None, &delta).unwrap();
        let b2 = base_builder(
            &root,
            key().public_key().to_der().unwrap(),
            &delta,
            BASE_LEAF,
        );
        assert!(issue_base(&b2, &rk, None, &base).is_err());
        // A plain certificate is not a base certificate.
        assert_eq!(
            reconstruct_delta(delta.der()).unwrap_err(),
            Error::DeltaCertificate(DeltaError::NotBaseCertificate)
        );
        let _ = dn("unused");
    }

    /// Owned extension from an OpenSSL-style `(name, value)` pair, for a leaf.
    fn leaf_ext(name: &str, value: &str) -> OwnedExtension {
        let spki = key().public_key().to_der().unwrap();
        let mut b = CertBuilder {
            serial: vec![1],
            issuer: dn("x"),
            subject: dn("x"),
            not_before: Time::from_unix(0).unwrap(),
            not_after: Time::from_unix(1).unwrap(),
            spki: spki.clone(),
            extensions: Vec::new(),
            force_v1: false,
        };
        b.add_extensions(
            &[(name.to_owned(), value.to_owned())],
            Issuer::SelfIssued { issuer_spki: &spki },
        )
        .unwrap();
        b.extensions.pop().unwrap()
    }

    fn ml_dsa_key() -> PrivateKey {
        PrivateKey::generate(KeySpec::MlDsa(
            crypto_core::pqc::mldsa::MlDsaParams::MlDsa65,
        ))
        .unwrap()
    }

    /// EC base, ML-DSA-65 delta (another subject, another SAN): both
    /// signatures verify and every delta field reads back.
    #[test]
    fn paired_request_round_trip() {
        let base_key = PrivateKey::generate(KeySpec::Ec(crypto_core::ec::EcCurve::P256)).unwrap();
        let delta_key = ml_dsa_key();
        let base = crate::csr::RequestBuilder {
            subject: dn("leaf.example"),
        };
        let base_san = leaf_ext("subjectAltName", "DNS:leaf.example");
        let delta_san = leaf_ext("subjectAltName", "DNS:pq.leaf.example");
        let params = DeltaRequestParams {
            subject: Some(dn("pq.leaf.example")),
            key: &delta_key,
            algorithm: None,
            extensions: vec![delta_san.clone()],
        };
        let csr = sign_paired_request(
            &base,
            &base_key,
            None,
            core::slice::from_ref(&base_san),
            &params,
        )
        .unwrap();
        // An ordinary PKCS#10 parser accepts it and its signature verifies.
        let req = csr.request().unwrap();
        req.verify_signature().unwrap();
        assert_eq!(req.attributes.len(), 3);

        let paired = verify_paired_request(&csr).unwrap();
        assert_eq!(paired.delta_subject().unwrap().raw, dn("pq.leaf.example"));
        assert_eq!(
            paired.delta_public_key().unwrap().to_der().unwrap(),
            delta_key.public_key().to_der().unwrap()
        );
        let exts = paired.delta_extensions().unwrap();
        assert_eq!(exts.len(), 1);
        assert_eq!(exts[0].value, delta_san.value.as_slice());
        // Other algorithm than the base: carried in the attribute.
        assert!(paired.delta.signature_algorithm.is_some());
        // Re-encoding the attribute value is byte-exact.
        let v = req
            .attributes
            .iter()
            .find(|a| a.oid == ID_AT_DELTA_CERTIFICATE_REQUEST)
            .unwrap()
            .values;
        assert_eq!(
            DeltaCertificateRequest::parse(v).unwrap().encode().unwrap(),
            v
        );
        // PEM round trip.
        let pem = csr.to_pem().unwrap();
        let back = crate::csr::Csr::from_pem(pem.as_bytes()).unwrap();
        verify_paired_request(&back).unwrap();
    }

    /// Same subject, same algorithm family, no delta extension: the optional
    /// fields are left out and the base values apply.
    #[test]
    fn paired_request_defaults() {
        let (base_key, delta_key) = (key(), key());
        let base = crate::csr::RequestBuilder {
            subject: dn("leaf.example"),
        };
        let san = leaf_ext("subjectAltName", "DNS:leaf.example");
        let params = DeltaRequestParams {
            subject: Some(dn("leaf.example")),
            key: &delta_key,
            algorithm: None,
            extensions: Vec::new(),
        };
        let csr = sign_paired_request(&base, &base_key, None, core::slice::from_ref(&san), &params)
            .unwrap();
        let paired = verify_paired_request(&csr).unwrap();
        assert!(paired.delta.subject.is_none());
        assert!(paired.delta.extensions.is_none());
        assert!(paired.delta.signature_algorithm.is_none());
        assert_eq!(paired.delta_subject().unwrap().raw, dn("leaf.example"));
        assert_eq!(
            paired.delta_extensions().unwrap()[0].value,
            san.value.as_slice()
        );
        // No base extension either: only the two paired attributes.
        let csr = sign_paired_request(&base, &base_key, None, &[], &params).unwrap();
        assert_eq!(csr.request().unwrap().attributes.len(), 2);
        assert!(
            verify_paired_request(&csr)
                .unwrap()
                .delta_extensions()
                .unwrap()
                .is_empty()
        );
    }

    /// Refusals: same key, plain request, one attribute missing, damaged
    /// delta or base signature, delta signature by another key.
    #[test]
    fn paired_request_refusals() {
        let (base_key, delta_key) = (key(), key());
        let base = crate::csr::RequestBuilder {
            subject: dn("leaf.example"),
        };
        let params = |k| DeltaRequestParams {
            subject: None,
            key: k,
            algorithm: None,
            extensions: Vec::new(),
        };
        assert_eq!(
            sign_paired_request(&base, &base_key, None, &[], &params(&base_key)).unwrap_err(),
            Error::DeltaCertificate(DeltaError::SameKey)
        );
        let plain = base.sign(&base_key, None).unwrap();
        assert_eq!(
            verify_paired_request(&plain).unwrap_err(),
            Error::DeltaCertificate(DeltaError::NotPairedRequest)
        );

        let csr = sign_paired_request(&base, &base_key, None, &[], &params(&delta_key)).unwrap();
        let req = csr.request().unwrap();
        let spki = base_key.public_key().to_der().unwrap();
        let attr_raw = |oid: &Oid| {
            let a = req.attributes.iter().find(|a| a.oid == *oid).unwrap();
            attribute(oid, a.values).unwrap()
        };
        let request_attr = attr_raw(&ID_AT_DELTA_CERTIFICATE_REQUEST);
        let sig_attr = attr_raw(&ID_AT_DELTA_CERTIFICATE_REQUEST_SIGNATURE);
        let resign = |attrs: &[Vec<u8>]| {
            let info = crate::csr::encode_request_info(&base.subject, &spki, attrs).unwrap();
            let alg = crate::csr::resolve_algorithm(&base_key, None).unwrap();
            crate::csr::sign_request_info(info, &base_key, &alg).unwrap()
        };
        // Only one of the two attributes.
        for only in [&request_attr, &sig_attr] {
            assert_eq!(
                verify_paired_request(&resign(core::slice::from_ref(only))).unwrap_err(),
                Error::DeltaCertificate(DeltaError::Malformed)
            );
        }
        // Damaged delta signature (base signature recomputed, so valid).
        let mut bad_sig = sig_attr.clone();
        let n = bad_sig.len();
        bad_sig[n - 1] ^= 1;
        assert!(verify_paired_request(&resign(&[request_attr.clone(), bad_sig])).is_err());
        // Attribute order does not matter to the delta signature: the
        // signature attribute first still verifies.
        verify_paired_request(&resign(&[sig_attr.clone(), request_attr.clone()])).unwrap();
        // Damaged base signature.
        let mut der = csr.der().to_vec();
        let n = der.len();
        der[n - 1] ^= 1;
        let tampered = crate::csr::Csr::from_der(der).unwrap();
        assert!(verify_paired_request(&tampered).is_err());
        // Delta signature made by a third key over the right info.
        let third = key();
        let info = crate::csr::encode_request_info(
            &base.subject,
            &spki,
            core::slice::from_ref(&request_attr),
        )
        .unwrap();
        let alg = crate::csr::resolve_algorithm(&third, None).unwrap();
        let forged = third.sign(&alg, &info).unwrap();
        let forged_attr = attribute(
            &ID_AT_DELTA_CERTIFICATE_REQUEST_SIGNATURE,
            &der::to_vec(&der::BitStringOctets(&forged)).unwrap(),
        )
        .unwrap();
        assert!(verify_paired_request(&resign(&[request_attr, forged_attr])).is_err());
    }

    /// Delta request attribute: two values, trailing data and an invalid
    /// key are malformed.
    #[test]
    fn delta_request_parse_refusals() {
        let spki = key().public_key().to_der().unwrap();
        let ok = DeltaCertificateRequest {
            subject: None,
            spki: &spki,
            extensions: None,
            signature_algorithm: None,
        }
        .encode()
        .unwrap();
        DeltaCertificateRequest::parse(&ok).unwrap();
        let two = [ok.clone(), ok.clone()].concat();
        assert_eq!(
            DeltaCertificateRequest::parse(&two).unwrap_err(),
            Error::DeltaCertificate(DeltaError::Malformed)
        );
        let bad_key = DeltaCertificateRequest {
            subject: None,
            spki: &[0x30, 0x00],
            extensions: None,
            signature_algorithm: None,
        }
        .encode()
        .unwrap();
        assert!(DeltaCertificateRequest::parse(&bad_key).is_err());
    }

    /// End to end: the CA issues the delta certificate, then the base
    /// certificate with the descriptor, from the verified paired request.
    #[test]
    fn paired_request_to_certificates() {
        let rk = key();
        let root = cert("Root", &rk, None, CA, 1);
        let (base_key, delta_key) = (key(), ml_dsa_key());
        let base = crate::csr::RequestBuilder {
            subject: dn("leaf.example"),
        };
        let params = DeltaRequestParams {
            subject: None,
            key: &delta_key,
            algorithm: None,
            extensions: Vec::new(),
        };
        let csr = sign_paired_request(&base, &base_key, None, &[], &params).unwrap();
        let paired = verify_paired_request(&csr).unwrap();
        let delta = cert("leaf.example", &delta_key, Some((&root, &rk)), LEAF, 7);
        assert_eq!(
            delta.cert().unwrap().subject.raw,
            paired.delta_subject().unwrap().raw
        );
        let b = base_builder(&root, paired.base.spki.to_vec(), &delta, BASE_LEAF);
        let base_cert = issue_base(&b, &rk, None, &delta).unwrap();
        let rebuilt = verify_paired(&base_cert, &rk.public_key(), &rk.public_key()).unwrap();
        assert_eq!(rebuilt.cert().unwrap().spki, paired.delta.spki);
    }
}
