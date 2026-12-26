//! PKCS#10 certificate signing requests (RFC 2986): strict parsing, proof of
//! possession (self-signature), building and signing.
//!
//! The PKCS#9 module is retired (`docs/specs/decisions.md` §1.12). Only
//! reading of **requested extensions** is restored, isolated here (§1.13):
//! attributes are parsed structurally only (`SEQUENCE { type, SET OF value }`)
//! to find `extensionRequest` (PKCS#9) or, failing that, `msExtReq`
//! (Microsoft), in OpenSSL's order. Other attributes (`challengePassword`…)
//! stay uninterpreted. Requested extensions are **exposed for inspection,
//! never copied by default**: copying goes through the explicit policy of
//! [`crate::issue::CertBuilder::apply_requested_extensions`]. A CSR built
//! here has no attribute, except the extension request when the caller
//! asks for one ([`RequestBuilder::sign_with_extensions`], `decisions.md`
//! §1.34: the high-level `CsrBuilder` requests its `subjectAltName`).
//!
//! ```text
//! CertificationRequest ::= SEQUENCE {
//!     certificationRequestInfo CertificationRequestInfo,
//!     signatureAlgorithm AlgorithmIdentifier, signature BIT STRING }
//! CertificationRequestInfo ::= SEQUENCE { version INTEGER { v1(0) },
//!     subject Name, subjectPKInfo SubjectPublicKeyInfo,
//!     attributes [0] IMPLICIT SET OF Attribute }
//! ```
//!
//! ## Guarantees and compatibility choices (decisions.md §1.1, §1.2)
//!
//! - **Strict DER**; version v1 only (RFC 2986 §4.1). OpenSSL reads another
//!   version and prints it `Unknown (n)`; it is rejected here
//!   ([`Error::InvalidRequestVersion`]): no profile defines it.
//! - Absent `attributes` tolerated when reading (legacy CSRs, like
//!   OpenSSL), **always written** (empty if needed), like OpenSSL.
//! - Attributes: duplicate type, empty value set, or several values for an
//!   extension list: CSR rejected.
//! - Requested extensions **parsed at read time**: a duplicate or malformed
//!   extension rejects the CSR (OpenSSL accepts it and ignores the list when
//!   printing). Deliberate deviation: a CA must not examine an ambiguous
//!   list.
//! - The CSR **only proves possession of the key**: the subject and requested
//!   extensions are untrusted; copying them is a matter of issuance policy.
//! - Signature: OpenSSL's default algorithm for the key
//!   ([`SignatureAlgorithm::default_for`]); SHA-1 and MD5 rejected for both
//!   signing and verification (§1.9).
//!
//! Validation: module tests; `tests/csr_oracles.rs` (`openssl req` CSRs
//! re-read and verified for every key family; CSRs built here byte-identical
//! to OpenSSL's for deterministic signatures and accepted by
//! `openssl req -verify`; identical `req -text`; tampering rejected).

use formats_store::der::{self, BitStringOctets, Constructed, Encode, Raw, Reader, SmallUint, Tag};
use formats_store::key::{PrivateKey, PublicKey};
use formats_store::oid::{ObjectIdentifier, Oid};
use formats_store::pem::{self, Label};
use formats_store::signature::SignatureAlgorithm;
use formats_store::spki::AlgorithmIdentifier;

use crate::Error;
use crate::certificate::verify_signed;
use crate::extension::Extension;
use crate::general_name::GeneralName;
use crate::name::Name;
use crate::ocsp::OwnedExtension;

/// PKCS#9 attribute `extensionRequest` (RFC 2985 §5.4.2).
pub const EXTENSION_REQUEST: Oid = Oid::from_dotted("1.2.840.113549.1.9.14");
/// Microsoft requested-extensions attribute (`msExtReq`).
pub const MS_EXT_REQ: Oid = Oid::from_dotted("1.3.6.1.4.1.311.2.1.14");

/// True if `oid` names a requested-extensions attribute
/// (`X509_REQ_extension_nid`).
#[must_use]
pub fn is_extension_request(oid: ObjectIdentifier<'_>) -> bool {
    oid == EXTENSION_REQUEST || oid == MS_EXT_REQ
}

/// CSR attribute, parsed structurally only.
#[derive(Clone, Copy, Debug)]
pub struct RawAttribute<'a> {
    /// Attribute type.
    pub oid: ObjectIdentifier<'a>,
    /// Content of the values `SET OF` (uninterpreted).
    pub values: &'a [u8],
}

/// Structural parsing of `attributes`: `SEQUENCE { OID, SET }`, unique
/// types, non-empty sets.
fn read_attributes(content: &[u8]) -> Result<Vec<RawAttribute<'_>>, Error> {
    let mut r = Reader::new(content);
    let mut out: Vec<RawAttribute<'_>> = Vec::new();
    while !r.is_empty() {
        let mut a = r.sequence()?;
        let oid = a.oid()?;
        let set = a.read(Tag::SET)?;
        a.finish()?;
        if set.value.is_empty() {
            return Err(Error::Format(formats_store::Error::InvalidAttribute));
        }
        if out.iter().any(|x| x.oid == oid) {
            return Err(Error::Format(formats_store::Error::DuplicateAttribute));
        }
        out.push(RawAttribute {
            oid,
            values: set.value,
        });
    }
    Ok(out)
}

/// Extensions of the `extensionRequest` attribute (else `msExtReq`): a single
/// value, `Extensions ::= SEQUENCE OF Extension`, without duplicates.
fn requested_extensions<'a>(attrs: &[RawAttribute<'a>]) -> Result<Vec<Extension<'a>>, Error> {
    let Some(attr) = attrs
        .iter()
        .find(|a| a.oid == EXTENSION_REQUEST)
        .or_else(|| attrs.iter().find(|a| a.oid == MS_EXT_REQ))
    else {
        return Ok(Vec::new());
    };
    let mut values = Reader::new(attr.values);
    let mut list = values.sequence().map_err(|_| Error::InvalidExtension)?;
    if !values.is_empty() {
        return Err(Error::InvalidExtension);
    }
    let mut out: Vec<Extension<'a>> = Vec::new();
    while !list.is_empty() {
        let e = Extension::read(&mut list)?;
        if out.iter().any(|x| x.oid == e.oid) {
            return Err(Error::DuplicateExtension);
        }
        out.push(e);
    }
    Ok(out)
}

/// Owned CSR (DER), parsed on construction.
#[derive(Clone, PartialEq, Eq)]
pub struct Csr {
    /// Full DER encoding.
    der: Vec<u8>,
}

impl core::fmt::Debug for Csr {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Csr({} bytes)", self.der.len())
    }
}

impl Csr {
    /// Takes ownership of a DER CSR after parsing it.
    ///
    /// # Errors
    ///
    /// As [`CertificationRequest::parse`].
    pub fn from_der(der: Vec<u8>) -> Result<Self, Error> {
        CertificationRequest::parse(&der)?;
        Ok(Self { der })
    }

    /// Reads the first PEM CSR (`CERTIFICATE REQUEST` or `NEW CERTIFICATE
    /// REQUEST`).
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] if there is no CSR block; PEM and parse errors.
    pub fn from_pem(text: &[u8]) -> Result<Self, Error> {
        for block in pem::iter(text) {
            let block = block?;
            if matches!(
                block.label(),
                Label::CertificateRequest | Label::NewCertificateRequest
            ) {
                return Self::from_der(block.decode_public()?);
            }
        }
        Err(Error::NotFound)
    }

    /// DER encoding.
    #[must_use]
    pub fn der(&self) -> &[u8] {
        &self.der
    }

    /// PEM `CERTIFICATE REQUEST`.
    ///
    /// # Errors
    ///
    /// Encoding error.
    pub fn to_pem(&self) -> Result<String, Error> {
        Ok(pem::encode_public("CERTIFICATE REQUEST", &self.der)?)
    }

    /// Parsed view.
    ///
    /// # Errors
    ///
    /// None in practice (parsed on construction).
    pub fn request(&self) -> Result<CertificationRequest<'_>, Error> {
        CertificationRequest::parse(&self.der)
    }
}

/// Parsed CSR (views into the DER).
#[derive(Clone, Debug)]
pub struct CertificationRequest<'a> {
    /// Full encoding.
    pub der: &'a [u8],
    /// `CertificationRequestInfo` (full encoding, signed).
    pub info: &'a [u8],
    /// Requested subject (unauthenticated).
    pub subject: Name<'a>,
    /// `SubjectPublicKeyInfo` (full encoding).
    pub spki: &'a [u8],
    /// Attributes (structural parsing only), in encoding order, requested
    /// extensions included.
    pub attributes: Vec<RawAttribute<'a>>,
    /// Requested extensions (`extensionRequest`, else `msExtReq`), in encoding
    /// order: **to inspect, never to copy unchecked** (see
    /// `CertBuilder::apply_requested_extensions`).
    pub extensions: Vec<Extension<'a>>,
    /// Signature algorithm.
    pub signature_algorithm: AlgorithmIdentifier<'a>,
    /// Signature (BIT STRING content, without unused bits).
    pub signature: &'a [u8],
}

impl<'a> CertificationRequest<'a> {
    /// Parses a DER CSR.
    ///
    /// # Errors
    ///
    /// Invalid DER; [`Error::InvalidRequestVersion`];
    /// [`Error::InvalidName`]; duplicate or valueless attribute
    /// (`formats_store::Error::DuplicateAttribute` / `InvalidAttribute`);
    /// [`Error::InvalidExtension`] / [`Error::DuplicateExtension`] for the
    /// requested-extensions list.
    pub fn parse(der: &'a [u8]) -> Result<Self, Error> {
        let mut r = Reader::new(der);
        let mut c = r.sequence()?;
        r.finish()?;
        let info_t = c.read(Tag::SEQUENCE)?;
        let mut ar = Reader::new(c.read(Tag::SEQUENCE)?.raw);
        let signature_algorithm = AlgorithmIdentifier::read(&mut ar)?;
        let signature = c
            .bit_string()?
            .as_octets()
            .ok_or(Error::Format(formats_store::Error::SignatureInvalid))?;
        c.finish()?;

        let mut t = c.enter(&info_t)?;
        if t.u64().map_err(|_| Error::InvalidRequestVersion)? != 0 {
            return Err(Error::InvalidRequestVersion);
        }
        let subject = Name::read(&mut t)?;
        let spki = t.read(Tag::SEQUENCE)?.raw;
        let attributes = match t.read_optional(Tag::context(0, true))? {
            Some(a) => read_attributes(a.value)?,
            None => Vec::new(),
        };
        t.finish()?;
        let extensions = requested_extensions(&attributes)?;
        Ok(Self {
            der,
            info: info_t.raw,
            subject,
            spki,
            attributes,
            extensions,
            signature_algorithm,
            signature,
        })
    }

    /// Requester's public key.
    ///
    /// # Errors
    ///
    /// Invalid key or unsupported family.
    pub fn public_key(&self) -> Result<PublicKey, Error> {
        Ok(PublicKey::from_der(self.spki)?)
    }

    /// Verifies the self-signature (proof of possession, `req -verify`).
    ///
    /// # Errors
    ///
    /// `SignatureInvalid`; unsupported key or algorithm; `Prohibited` (SHA-1,
    /// MD5).
    pub fn verify_signature(&self) -> Result<(), Error> {
        let key = self.public_key()?;
        verify_signed(&self.signature_algorithm, self.info, self.signature, &key)
    }
}

/// Encodes an extension list (`Extensions ::= SEQUENCE OF Extension`,
/// `critical` omitted when `FALSE`, DER `DEFAULT` rule).
///
/// # Errors
///
/// [`Error::DuplicateExtension`]; encoding error.
pub fn encode_extensions(exts: &[Extension<'_>]) -> Result<Vec<u8>, Error> {
    let mut body = Vec::new();
    for (i, e) in exts.iter().enumerate() {
        if exts.iter().skip(i + 1).any(|x| x.oid == e.oid) {
            return Err(Error::DuplicateExtension);
        }
        let oid = crate::encode_tlv(Tag(0x06), e.oid.as_bytes())?;
        let crit = der::to_vec(&der::Boolean(true))?;
        let val = der::to_vec(&der::OctetString(e.value))?;
        let mut items: Vec<&dyn Encode> = Vec::with_capacity(3);
        let (o, c, v) = (Raw(&oid), Raw(&crit), Raw(&val));
        items.push(&o);
        if e.critical {
            items.push(&c);
        }
        items.push(&v);
        body.extend_from_slice(&der::to_vec(&Constructed {
            tag: Tag::SEQUENCE,
            items: &items,
        })?);
    }
    crate::encode_tlv(Tag::SEQUENCE, &body)
}

/// CSR builder (`X509_REQ_new` … `X509_REQ_sign`). Its only possible
/// attribute is the extension request ([`RequestBuilder::sign_with_extensions`]):
/// other PKCS#9 attributes stay retired (§1.12).
#[derive(Clone, Debug, Default)]
pub struct RequestBuilder {
    /// Subject (DER of a `Name`, e.g. [`crate::name::NameBuilder::to_der`]).
    pub subject: Vec<u8>,
}

impl RequestBuilder {
    /// Signs the request with `key` and `alg` (OpenSSL's default for the key if
    /// `None`).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidName`] if the subject is not a `Name`; key cannot sign;
    /// `Prohibited` (SHA-1); `crypto-core` errors.
    pub fn sign(&self, key: &PrivateKey, alg: Option<&SignatureAlgorithm>) -> Result<Csr, Error> {
        self.sign_with_extensions(key, alg, &[])
    }

    /// Like [`Self::sign`], also requesting `extensions` in an
    /// `extensionRequest` attribute (as `X509_REQ_add_extensions`); with no
    /// extension the request is identical to [`Self::sign`]'s. The requested
    /// extensions are only a request: the CA copies them under its own
    /// policy (§1.13).
    ///
    /// # Errors
    ///
    /// As [`Self::sign`]; [`Error::DuplicateExtension`]; invalid OID.
    pub fn sign_with_extensions(
        &self,
        key: &PrivateKey,
        alg: Option<&SignatureAlgorithm>,
        extensions: &[OwnedExtension],
    ) -> Result<Csr, Error> {
        Name::parse(&self.subject)?;
        let alg = resolve_algorithm(key, alg)?;
        let spki = key.public_key().to_der()?;
        let attrs: Vec<Vec<u8>> = extension_request_attribute(extensions)?
            .into_iter()
            .collect();
        let info = encode_request_info(&self.subject, &spki, &attrs)?;
        sign_request_info(info, key, &alg)
    }
}

/// `alg`, else the default signature algorithm for `key`.
pub(crate) fn resolve_algorithm(
    key: &PrivateKey,
    alg: Option<&SignatureAlgorithm>,
) -> Result<SignatureAlgorithm, Error> {
    match alg {
        Some(a) => Ok(*a),
        None => Ok(SignatureAlgorithm::default_for(&key.public_key())?),
    }
}

/// `extensionRequest` attribute (`SEQUENCE { OID, SET { Extensions } }`)
/// for `extensions`; `None` for an empty list.
pub(crate) fn extension_request_attribute(
    extensions: &[OwnedExtension],
) -> Result<Option<Vec<u8>>, Error> {
    if extensions.is_empty() {
        return Ok(None);
    }
    let list = encode_owned_extensions(extensions)?;
    let mut attr = crate::encode_tlv(Tag::OID, EXTENSION_REQUEST.as_bytes())?;
    attr.extend_from_slice(&crate::encode_tlv(Tag::SET, &list)?);
    Ok(Some(crate::encode_tlv(Tag::SEQUENCE, &attr)?))
}

/// [`encode_extensions`] for owned extensions.
pub(crate) fn encode_owned_extensions(extensions: &[OwnedExtension]) -> Result<Vec<u8>, Error> {
    let borrowed: Vec<Extension<'_>> = extensions
        .iter()
        .map(|e| {
            Ok(Extension {
                oid: ObjectIdentifier::from_content(&e.oid).map_err(|_| Error::InvalidExtension)?,
                critical: e.critical,
                explicit_false: false,
                value: &e.value,
            })
        })
        .collect::<Result<_, Error>>()?;
    encode_extensions(&borrowed)
}

/// `CertificationRequestInfo` (version 0) with the full attribute encodings
/// `attrs`, in order; `attributes [0]` is always written, empty without
/// attributes (like OpenSSL).
pub(crate) fn encode_request_info(
    subject: &[u8],
    spki: &[u8],
    attrs: &[Vec<u8>],
) -> Result<Vec<u8>, Error> {
    let attrs_der = crate::encode_tlv(Tag::context(0, true), &attrs.concat())?;
    Ok(der::to_vec(&Constructed {
        tag: Tag::SEQUENCE,
        items: &[&SmallUint(0), &Raw(subject), &Raw(spki), &Raw(&attrs_der)],
    })?)
}

/// Signs `info` with `key` under `alg` and assembles the `CertificationRequest`.
pub(crate) fn sign_request_info(
    info: Vec<u8>,
    key: &PrivateKey,
    alg: &SignatureAlgorithm,
) -> Result<Csr, Error> {
    let sig = key.sign(alg, &info)?;
    let alg_der = alg.to_der()?;
    let csr = der::to_vec(&Constructed {
        tag: Tag::SEQUENCE,
        items: &[&Raw(&info), &Raw(&alg_der), &BitStringOctets(&sig)],
    })?;
    Csr::from_der(csr)
}

/// `subjectAltName` extension (RFC 5280 §4.2.1.6) carrying `names`, in
/// order; `critical` must be set when the subject name is empty. DNS names
/// and email addresses must be non-empty printable ASCII without spaces
/// (emails with one `@`), IP addresses 4 or 16 bytes, URIs non-empty
/// printable ASCII.
///
/// # Errors
///
/// [`Error::InvalidName`] for an empty list or an invalid name; encoding
/// error.
pub fn subject_alt_name(
    names: &[GeneralName<'_>],
    critical: bool,
) -> Result<OwnedExtension, Error> {
    if names.is_empty() {
        return Err(Error::InvalidName);
    }
    let printable = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic());
    let mut body = Vec::new();
    for n in names {
        let ok = match n {
            GeneralName::Dns(s) | GeneralName::Uri(s) => printable(s),
            GeneralName::Rfc822(s) => printable(s) && s.bytes().filter(|b| *b == b'@').count() == 1,
            GeneralName::Ip(ip) => matches!(ip.len(), 4 | 16),
            _ => true,
        };
        if !ok {
            return Err(Error::InvalidName);
        }
        body.extend_from_slice(&n.to_der()?);
    }
    let value = crate::encode_tlv(Tag::SEQUENCE, &body)?;
    // Re-read: the encoding is a valid `GeneralNames`.
    crate::general_name::parse_general_names(&value)?;
    Ok(OwnedExtension {
        oid: crate::extension::oids::SUBJECT_ALT_NAME.as_bytes().to_vec(),
        critical,
        value,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::name::{NameBuilder, StringMask};
    use formats_store::oid::Oid;

    #[test]
    fn build_parse_verify_and_tamper() {
        // Ed25519 PKCS#8, seed of RFC 8032 §7.1 vector 1 (public).
        let mut p8 = vec![
            0x30, 0x2E, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        p8.extend_from_slice(&[
            0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec,
            0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03,
            0x1c, 0xae, 0x7f, 0x60,
        ]);
        let key = PrivateKey::from_der(&p8).unwrap();
        let mut n = NameBuilder::new(StringMask::UTF8ONLY);
        n.push(Oid::from_dotted("2.5.4.3").as_oid(), "csr.example", false)
            .unwrap();
        let b = RequestBuilder {
            subject: n.to_der().unwrap(),
        };
        let csr = b.sign(&key, None).unwrap();
        let r = csr.request().unwrap();
        r.verify_signature().unwrap();
        assert!(r.attributes.is_empty());
        assert!(r.extensions.is_empty());
        // Tampered subject: signature rejected.
        let mut bad = csr.der().to_vec();
        let pos = bad.windows(3).position(|w| w == b"csr").unwrap();
        bad[pos] = b'C';
        assert!(
            CertificationRequest::parse(&bad)
                .unwrap()
                .verify_signature()
                .is_err()
        );
    }

    /// Requested `subjectAltName`: written, read back, still verified.
    #[test]
    fn extension_request_is_written() {
        let key = PrivateKey::generate(formats_store::key::KeySpec::Ed25519).unwrap();
        let mut n = NameBuilder::new(StringMask::UTF8ONLY);
        n.push(Oid::from_dotted("2.5.4.3").as_oid(), "csr.example", false)
            .unwrap();
        let b = RequestBuilder {
            subject: n.to_der().unwrap(),
        };
        let san = subject_alt_name(
            &[
                GeneralName::Dns("csr.example"),
                GeneralName::Ip(&[192, 0, 2, 1]),
                GeneralName::Rfc822("a@csr.example"),
            ],
            false,
        )
        .unwrap();
        let csr = b
            .sign_with_extensions(&key, None, std::slice::from_ref(&san))
            .unwrap();
        let r = csr.request().unwrap();
        r.verify_signature().unwrap();
        assert_eq!(r.extensions.len(), 1);
        assert_eq!(r.extensions[0].value, san.value.as_slice());
        // Without extensions: same bytes as `sign` (deterministic Ed25519).
        assert_eq!(
            b.sign_with_extensions(&key, None, &[]).unwrap().der(),
            b.sign(&key, None).unwrap().der()
        );
        // Duplicate extension; invalid names.
        assert_eq!(
            b.sign_with_extensions(&key, None, &[san.clone(), san])
                .err(),
            Some(Error::DuplicateExtension)
        );
        for bad in [
            GeneralName::Dns(""),
            GeneralName::Dns("a b"),
            GeneralName::Rfc822("no-at"),
            GeneralName::Ip(&[1, 2, 3]),
        ] {
            assert_eq!(
                subject_alt_name(&[bad], false).err(),
                Some(Error::InvalidName)
            );
        }
        assert_eq!(subject_alt_name(&[], false).err(), Some(Error::InvalidName));
    }

    /// `extensionRequest`: read; duplicates and multiple values rejected.
    #[test]
    fn extension_request_is_read_strictly() {
        let ku = [0x03u8, 0x02, 0x07, 0x80];
        let ext = |oid: &Oid| {
            let o = crate::encode_tlv(Tag(0x06), oid.as_bytes()).unwrap();
            let v = der::to_vec(&der::OctetString(&ku)).unwrap();
            crate::encode_tlv(Tag::SEQUENCE, &[o, v].concat()).unwrap()
        };
        let attr = |values: &[u8]| {
            let o = crate::encode_tlv(Tag(0x06), EXTENSION_REQUEST.as_bytes()).unwrap();
            let set = crate::encode_tlv(Tag::SET, values).unwrap();
            crate::encode_tlv(Tag::SEQUENCE, &[o, set].concat()).unwrap()
        };
        let one = ext(&crate::extension::oids::KEY_USAGE);
        let list = crate::encode_tlv(Tag::SEQUENCE, &one).unwrap();
        let attrs = attr(&list);
        let parsed = read_attributes(&attrs).unwrap();
        let exts = requested_extensions(&parsed).unwrap();
        assert_eq!(exts.len(), 1);
        assert_eq!(exts[0].value, &ku);
        // Duplicate extension.
        let dup = crate::encode_tlv(Tag::SEQUENCE, &[one.clone(), one.clone()].concat()).unwrap();
        let dup_attr = attr(&dup);
        let parsed = read_attributes(&dup_attr).unwrap();
        assert_eq!(
            requested_extensions(&parsed).err(),
            Some(Error::DuplicateExtension)
        );
        // Two values for the attribute.
        let two_attr = attr(&[list.clone(), list.clone()].concat());
        let parsed = read_attributes(&two_attr).unwrap();
        assert_eq!(
            requested_extensions(&parsed).err(),
            Some(Error::InvalidExtension)
        );
        // Duplicate attribute.
        assert!(read_attributes(&[attrs.clone(), attrs].concat()).is_err());
    }
}
