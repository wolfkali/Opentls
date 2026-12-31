//! OCSP (RFC 6960): certificate identifiers (`CertID`), requests and
//! responses (strict parsing, building, signing), response verification
//! (`OCSP_basic_verify`), freshness (`OCSP_check_validity`) and nonce
//! (`OCSP_check_nonce`).
//!
//! ```text
//! OCSPRequest ::= SEQUENCE { tbsRequest TBSRequest,
//!     optionalSignature [0] EXPLICIT Signature OPTIONAL }
//! TBSRequest ::= SEQUENCE { version [0] EXPLICIT Version DEFAULT v1,
//!     requestorName [1] EXPLICIT GeneralName OPTIONAL,
//!     requestList SEQUENCE OF Request,
//!     requestExtensions [2] EXPLICIT Extensions OPTIONAL }
//! CertID ::= SEQUENCE { hashAlgorithm AlgorithmIdentifier,
//!     issuerNameHash OCTET STRING, issuerKeyHash OCTET STRING,
//!     serialNumber CertificateSerialNumber }
//! OCSPResponse ::= SEQUENCE { responseStatus ENUMERATED,
//!     responseBytes [0] EXPLICIT ResponseBytes OPTIONAL }
//! BasicOCSPResponse ::= SEQUENCE { tbsResponseData ResponseData,
//!     signatureAlgorithm AlgorithmIdentifier, signature BIT STRING,
//!     certs [0] EXPLICIT SEQUENCE OF Certificate OPTIONAL }
//! ResponseData ::= SEQUENCE { version [0] EXPLICIT Version DEFAULT v1,
//!     responderID ResponderID, producedAt GeneralizedTime,
//!     responses SEQUENCE OF SingleResponse,
//!     responseExtensions [1] EXPLICIT Extensions OPTIONAL }
//! ```
//!
//! ## Contract (OpenSSL 4.0, `crypto/ocsp`, documented port)
//!
//! - `CertID`: digest of the issuer name DER and of the issuer public key
//!   (BIT STRING content), `NULL` parameters; compared by algorithm, digests,
//!   then serial number. OpenSSL defaults to SHA-1; OpenTLS defaults to
//!   SHA-256 ([`CertIdHash::DEFAULT`]) and uses SHA-1 only as an identifier
//!   when the peer or responder requires it (§1.11, case 3).
//! - Nonce: extension whose value is a DER OCTET STRING of 16 random bytes
//!   (`OCSP_request_add1_nonce`); copied as is into the response
//!   (`OCSP_copy_nonce`).
//! - Verification (`OCSP_basic_verify`): signer looked up by `ResponderID`
//!   (name or SHA-1 of the key) among the supplied certificates, then those
//!   of the response; signature; signer chain (`ocsphelper` purpose, response
//!   and supplied certificates as untrusted, `noCheck` disables the CRL
//!   check); the signer must be the issuer of the target certificates, or a
//!   delegated responder (`OCSPSigning`) issued by it. Without auxiliary
//!   trust settings, any other case fails (`ROOT_CA_NOT_TRUSTED`).
//!
//! ## Guarantees
//!
//! Strict DER (v1 versions only, no duplicate extensions), zero panics, no
//! network access: HTTP transport belongs to the CLI.
//!
//! Validation: module tests; `tests/ocsp_oracles.rs` (requests identical to
//! `openssl ocsp -reqout`, identical `-req_text` / `-resp_text`, responses
//! built here verified by `openssl ocsp`, verification verdicts compared).

use crypto_core::digest::DigestAlgorithm;
use formats_store::der::{
    self, BitStringOctets, Constructed, Null, OctetString, Primitive, Raw, Reader, Tag, Time,
};
use formats_store::key::{PrivateKey, PublicKey};
use formats_store::oid::{ObjectIdentifier, Oid};
use formats_store::signature::{self, SignatureAlgorithm};
use formats_store::spki::{AlgorithmIdentifier, SubjectPublicKeyInfo};

use crate::certificate::{Certificate, verify_signed};
use crate::extension::Extension;
use crate::general_name::GeneralName;
use crate::name::Name;
use crate::verify::{self, Purpose, TrustStore, VerifyError, VerifyParams};
use crate::{Error, X509};

/// OCSP-specific OIDs.
pub mod ocsp_oids {
    use formats_store::oid::Oid;
    /// `id-pkix-ocsp-basic`.
    pub const BASIC: Oid = Oid::from_dotted("1.3.6.1.5.5.7.48.1.1");
    /// `id-pkix-ocsp-nonce`.
    pub const NONCE: Oid = Oid::from_dotted("1.3.6.1.5.5.7.48.1.2");
    /// `id-pkix-ocsp-crl`.
    pub const CRL_ID: Oid = Oid::from_dotted("1.3.6.1.5.5.7.48.1.3");
    /// `id-pkix-ocsp-nocheck`.
    pub const NOCHECK: Oid = Oid::from_dotted("1.3.6.1.5.5.7.48.1.5");
    /// `id-pkix-ocsp-archive-cutoff`.
    pub const ARCHIVE_CUTOFF: Oid = Oid::from_dotted("1.3.6.1.5.5.7.48.1.6");
}

/// Default nonce length (`OCSP_DEFAULT_NONCE_LENGTH`).
pub const NONCE_LEN: usize = 16;

/// `OCSPResponseStatus`.
pub mod status {
    /// `successful`.
    pub const SUCCESSFUL: u8 = 0;
    /// `malformedRequest`.
    pub const MALFORMED_REQUEST: u8 = 1;
    /// `internalError`.
    pub const INTERNAL_ERROR: u8 = 2;
    /// `tryLater`.
    pub const TRY_LATER: u8 = 3;
    /// `sigRequired`.
    pub const SIG_REQUIRED: u8 = 5;
    /// `unauthorized`.
    pub const UNAUTHORIZED: u8 = 6;
}

/// Label of an `OCSPResponseStatus` (`OCSP_response_status_str`).
#[must_use]
pub const fn response_status_str(s: u8) -> &'static str {
    match s {
        0 => "successful",
        1 => "malformedrequest",
        2 => "internalerror",
        3 => "trylater",
        5 => "sigrequired",
        6 => "unauthorized",
        _ => "(UNKNOWN)",
    }
}

/// Label of a revocation reason (`OCSP_crl_reason_str`).
#[must_use]
pub const fn crl_reason_str(r: i64) -> &'static str {
    match r {
        0 => "unspecified",
        1 => "keyCompromise",
        2 => "cACompromise",
        3 => "affiliationChanged",
        4 => "superseded",
        5 => "cessationOfOperation",
        6 => "certificateHold",
        8 => "removeFromCRL",
        9 => "privilegeWithdrawn",
        10 => "aACompromise",
        _ => "(UNKNOWN)",
    }
}

/// Reads extensions (`[n] EXPLICIT Extensions`) without duplicates.
fn read_exts<'a>(r: &mut Reader<'a>, n: u8) -> Result<Vec<Extension<'a>>, Error> {
    let Some(mut x) = r.explicit(n)? else {
        return Ok(Vec::new());
    };
    let mut list = x.sequence()?;
    x.finish()?;
    let mut out: Vec<Extension<'a>> = Vec::new();
    while !list.is_empty() {
        let e = Extension::read(&mut list)?;
        if out.iter().any(|o| o.oid == e.oid) {
            return Err(Error::DuplicateExtension);
        }
        out.push(e);
    }
    if out.is_empty() {
        return Err(Error::InvalidExtension);
    }
    Ok(out)
}

/// Reads `version [0] EXPLICIT Version DEFAULT v1` (only v1 exists).
fn read_v1(r: &mut Reader<'_>) -> Result<u64, Error> {
    if let Some(mut v) = r.explicit(0)? {
        let n = v.u64()?;
        v.finish()?;
        if n != 0 {
            return Err(Error::InvalidVersion);
        }
    }
    Ok(0)
}

/// Reads `certs [0] EXPLICIT SEQUENCE OF Certificate OPTIONAL`.
fn read_certs(r: &mut Reader<'_>) -> Result<Vec<X509>, Error> {
    let Some(mut c) = r.explicit(0)? else {
        return Ok(Vec::new());
    };
    let mut list = c.sequence()?;
    c.finish()?;
    let mut out = Vec::new();
    while !list.is_empty() {
        out.push(X509::from_der(list.read(Tag::SEQUENCE)?.raw.to_vec())?);
    }
    Ok(out)
}

/// Encodes `[n] EXPLICIT Extensions` (empty: nothing).
fn encode_exts(exts: &[OwnedExtension], n: u8) -> Result<Vec<u8>, Error> {
    if exts.is_empty() {
        return Ok(Vec::new());
    }
    let borrowed: Vec<Extension<'_>> = exts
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
    let seq = crate::csr::encode_extensions(&borrowed)?;
    crate::encode_tlv(Tag::context(n, true), &seq)
}

/// Owned extension (building).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedExtension {
    /// DER content of the OID.
    pub oid: Vec<u8>,
    /// Critical.
    pub critical: bool,
    /// Value (content of the `extnValue` OCTET STRING).
    pub value: Vec<u8>,
}

impl OwnedExtension {
    /// Nonce extension: `extnValue` = DER OCTET STRING of `nonce`.
    ///
    /// # Errors
    ///
    /// Encoding error.
    pub fn nonce(nonce: &[u8]) -> Result<Self, Error> {
        Ok(Self {
            oid: ocsp_oids::NONCE.as_bytes().to_vec(),
            critical: false,
            value: der::to_vec(&OctetString(nonce))?,
        })
    }

    /// Copy of a parsed extension.
    #[must_use]
    pub fn from_ext(e: &Extension<'_>) -> Self {
        Self {
            oid: e.oid.as_bytes().to_vec(),
            critical: e.critical,
            value: e.value.to_vec(),
        }
    }
}

/// Random nonce of [`NONCE_LEN`] bytes.
///
/// # Errors
///
/// `crypto-core` generator failure.
pub fn random_nonce() -> Result<Vec<u8>, Error> {
    let mut n = vec![0u8; NONCE_LEN];
    crypto_core::rand::bytes(&mut n)?;
    Ok(n)
}

/// Digest of an OCSP `CertID`.
///
/// SHA-1 is not a `DigestAlgorithm`: it is represented separately and
/// computed by the identifier API (`docs/specs/decisions.md` §1.11, case 3),
/// only when the peer or responder requires it. OpenTLS's default for a new
/// request is SHA-256 ([`CertIdHash::DEFAULT`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertIdHash {
    /// SHA-1 (OCSP identifier required by the peer, §1.11 case 3).
    Sha1,
    /// Generic digest (SHA-256 and up).
    Digest(DigestAlgorithm),
}

impl CertIdHash {
    /// OpenTLS default for a new request: SHA-256 (§1.11).
    pub const DEFAULT: Self = Self::Digest(DigestAlgorithm::Sha256);

    /// OID of the hash.
    fn oid(self) -> Result<Oid, Error> {
        match self {
            Self::Sha1 => Ok(formats_store::oid::SHA1),
            Self::Digest(md) => Ok(signature::digest_oid(md)?),
        }
    }

    /// Hash length.
    fn len(self) -> usize {
        match self {
            Self::Sha1 => crypto_core::sha1_id::SHA1_LEN,
            Self::Digest(md) => signature::digest_len(md),
        }
    }

    /// Hash of `data`.
    fn hash(self, data: &[u8]) -> Result<Vec<u8>, Error> {
        match self {
            // SHA-1: exception §1.11, case 3 (OCSP `CertID`).
            Self::Sha1 => Ok(crypto_core::sha1_id::sha1_identifier(
                crypto_core::sha1_id::Sha1Use::Ocsp,
                &[data],
            )
            .to_vec()),
            Self::Digest(md) => Ok(signature::digest(md, &[data])?),
        }
    }

    /// Digest named by an `AlgorithmIdentifier` (`None` if unknown or
    /// refused).
    fn from_algorithm(alg: &AlgorithmIdentifier<'_>) -> Option<Self> {
        if alg.oid == formats_store::oid::SHA1 && alg.params_absent_or_null() {
            return Some(Self::Sha1);
        }
        signature::digest_from_algorithm(alg).ok().map(Self::Digest)
    }
}

/// Certificate identifier (`CertID`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertId {
    /// `AlgorithmIdentifier` of the hash (full DER).
    pub hash_algorithm: Vec<u8>,
    /// OID of the hash (DER content).
    pub hash_oid: Vec<u8>,
    /// `issuerNameHash`.
    pub name_hash: Vec<u8>,
    /// `issuerKeyHash`.
    pub key_hash: Vec<u8>,
    /// `serialNumber` (INTEGER content; empty for an issuer-only identifier).
    pub serial: Vec<u8>,
}

impl CertId {
    /// `OCSP_cert_id_new`: digests of the issuer's name (DER) and public key
    /// (BIT STRING content).
    fn build(
        md: CertIdHash,
        issuer_name: &[u8],
        issuer_spki: &[u8],
        serial: &[u8],
    ) -> Result<Self, Error> {
        let oid = md.oid()?;
        let hash_algorithm = der::to_vec(&Constructed {
            tag: Tag::SEQUENCE,
            items: &[&oid, &Null],
        })?;
        let spki = SubjectPublicKeyInfo::parse(issuer_spki)?;
        Ok(Self {
            hash_algorithm,
            hash_oid: oid.as_bytes().to_vec(),
            name_hash: md.hash(issuer_name)?,
            key_hash: md.hash(spki.public_key.raw_bytes())?,
            serial: serial.to_vec(),
        })
    }

    /// `OCSP_cert_to_id(md, subject, issuer)`.
    ///
    /// # Errors
    ///
    /// Digest without OID; invalid issuer SPKI.
    pub fn new(
        md: CertIdHash,
        subject: &Certificate<'_>,
        issuer: &Certificate<'_>,
    ) -> Result<Self, Error> {
        Self::build(md, subject.issuer.raw, issuer.spki, subject.serial)
    }

    /// `OCSP_cert_to_id(md, NULL, issuer)`: issuer identifier.
    ///
    /// # Errors
    ///
    /// As [`CertId::new`].
    pub fn for_issuer(md: CertIdHash, issuer: &Certificate<'_>) -> Result<Self, Error> {
        Self::build(md, issuer.subject.raw, issuer.spki, &[])
    }

    /// Reads a `CertID`.
    ///
    /// # Errors
    ///
    /// Invalid DER.
    pub fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        let mut s = r.sequence()?;
        let alg_t = s.read(Tag::SEQUENCE)?;
        let mut ar = Reader::new(alg_t.raw);
        let alg = AlgorithmIdentifier::read(&mut ar)?;
        let name_hash = s.octet_string()?.to_vec();
        let key_hash = s.octet_string()?.to_vec();
        let serial = s.read(Tag::INTEGER)?;
        // DER INTEGER: not empty, minimal.
        serial.as_integer()?;
        let serial = serial.value.to_vec();
        s.finish()?;
        Ok(Self {
            hash_algorithm: alg_t.raw.to_vec(),
            hash_oid: alg.oid.as_bytes().to_vec(),
            name_hash,
            key_hash,
            serial,
        })
    }

    /// DER encoding.
    ///
    /// # Errors
    ///
    /// Encoding error.
    pub fn to_der(&self) -> Result<Vec<u8>, Error> {
        Ok(der::to_vec(&Constructed {
            tag: Tag::SEQUENCE,
            items: &[
                &Raw(&self.hash_algorithm),
                &OctetString(&self.name_hash),
                &OctetString(&self.key_hash),
                &Primitive {
                    tag: Tag::INTEGER,
                    content: &self.serial,
                },
            ],
        })?)
    }

    /// `OCSP_id_issuer_cmp == 0`: same algorithm and same digests.
    #[must_use]
    pub fn issuer_eq(&self, o: &Self) -> bool {
        self.hash_oid == o.hash_oid && self.name_hash == o.name_hash && self.key_hash == o.key_hash
    }

    /// `OCSP_id_cmp == 0`: same issuer and same serial number.
    #[must_use]
    pub fn matches(&self, o: &Self) -> bool {
        self.issuer_eq(o) && self.serial == o.serial
    }

    /// Digest used (if known).
    #[must_use]
    pub fn digest(&self) -> Option<CertIdHash> {
        let mut r = Reader::new(&self.hash_algorithm);
        let alg = AlgorithmIdentifier::read(&mut r).ok()?;
        CertIdHash::from_algorithm(&alg)
    }
}

/// Owned OCSP request (DER).
#[derive(Clone, PartialEq, Eq)]
pub struct OcspRequest {
    /// DER encoding.
    der: Vec<u8>,
}

impl core::fmt::Debug for OcspRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "OcspRequest({} bytes)", self.der.len())
    }
}

impl OcspRequest {
    /// Takes ownership of a DER request after parsing it.
    ///
    /// # Errors
    ///
    /// As [`Request::parse`].
    pub fn from_der(der: Vec<u8>) -> Result<Self, Error> {
        Request::parse(&der)?;
        Ok(Self { der })
    }

    /// DER encoding.
    #[must_use]
    pub fn der(&self) -> &[u8] {
        &self.der
    }

    /// Parsed view.
    ///
    /// # Errors
    ///
    /// None in practice.
    pub fn request(&self) -> Result<Request<'_>, Error> {
        Request::parse(&self.der)
    }
}

/// Request for one certificate (`Request`).
#[derive(Clone, Debug)]
pub struct SingleRequest<'a> {
    /// Target certificate.
    pub cert_id: CertId,
    /// `singleRequestExtensions`.
    pub extensions: Vec<Extension<'a>>,
}

/// Optional request signature.
#[derive(Clone, Debug)]
pub struct RequestSignature<'a> {
    /// Algorithm.
    pub algorithm: AlgorithmIdentifier<'a>,
    /// Signature.
    pub signature: &'a [u8],
    /// Attached certificates.
    pub certs: Vec<X509>,
}

/// Parsed OCSP request.
#[derive(Clone, Debug)]
pub struct Request<'a> {
    /// `TBSRequest` (full encoding, signed if applicable).
    pub tbs: &'a [u8],
    /// Version (0: v1).
    pub version: u64,
    /// `requestorName`.
    pub requestor: Option<GeneralName<'a>>,
    /// Requests.
    pub requests: Vec<SingleRequest<'a>>,
    /// `requestExtensions`.
    pub extensions: Vec<Extension<'a>>,
    /// Optional signature.
    pub signature: Option<RequestSignature<'a>>,
}

impl<'a> Request<'a> {
    /// Parses a DER request.
    ///
    /// # Errors
    ///
    /// Invalid DER; version other than v1; duplicate extension.
    pub fn parse(der: &'a [u8]) -> Result<Self, Error> {
        let mut r = Reader::new(der);
        let mut outer = r.sequence()?;
        r.finish()?;
        let tbs_t = outer.read(Tag::SEQUENCE)?;
        let signature = match outer.explicit(0)? {
            Some(mut s) => {
                let mut sig = s.sequence()?;
                s.finish()?;
                let algorithm = AlgorithmIdentifier::read(&mut sig)?;
                let signature = sig
                    .bit_string()?
                    .as_octets()
                    .ok_or(Error::Format(formats_store::Error::SignatureInvalid))?;
                let certs = read_certs(&mut sig)?;
                sig.finish()?;
                Some(RequestSignature {
                    algorithm,
                    signature,
                    certs,
                })
            }
            None => None,
        };
        outer.finish()?;
        let mut t = outer.enter(&tbs_t)?;
        let version = read_v1(&mut t)?;
        let requestor = match t.explicit(1)? {
            Some(mut g) => {
                let n = GeneralName::read(&mut g)?;
                g.finish()?;
                Some(n)
            }
            None => None,
        };
        let mut list = t.sequence()?;
        let mut requests = Vec::new();
        while !list.is_empty() {
            let mut one = list.sequence()?;
            let cert_id = CertId::read(&mut one)?;
            let extensions = read_exts(&mut one, 0)?;
            one.finish()?;
            requests.push(SingleRequest {
                cert_id,
                extensions,
            });
        }
        let extensions = read_exts(&mut t, 2)?;
        t.finish()?;
        Ok(Self {
            tbs: tbs_t.raw,
            version,
            requestor,
            requests,
            extensions,
            signature,
        })
    }

    /// Value of the nonce extension (`extnValue`), if present.
    #[must_use]
    pub fn nonce(&self) -> Option<&'a [u8]> {
        self.extensions
            .iter()
            .find(|e| e.oid == ocsp_oids::NONCE)
            .map(|e| e.value)
    }

    /// Verifies the signature of a signed request with `key`
    /// (`OCSP_REQUEST_verify`).
    ///
    /// # Errors
    ///
    /// Unsigned request (`NotFound`); invalid signature.
    pub fn verify_signature(&self, key: &PublicKey) -> Result<(), Error> {
        let s = self.signature.as_ref().ok_or(Error::NotFound)?;
        verify_signed(&s.algorithm, self.tbs, s.signature, key)
    }
}

/// OCSP request builder.
#[derive(Clone, Debug, Default)]
pub struct RequestBuilder {
    /// Target certificates.
    pub ids: Vec<CertId>,
    /// Nonce (raw bytes, encoded as an OCTET STRING in the extension).
    pub nonce: Option<Vec<u8>>,
}

impl RequestBuilder {
    /// `TBSRequest` (with `requestorName` if applicable).
    fn tbs(&self, requestor: Option<&[u8]>) -> Result<Vec<u8>, Error> {
        self.tbs_with(requestor, &[])
    }

    /// `TBSRequest` with `extra` request extensions after the nonce.
    fn tbs_with(
        &self,
        requestor: Option<&[u8]>,
        extra: &[OwnedExtension],
    ) -> Result<Vec<u8>, Error> {
        let mut list = Vec::new();
        for id in &self.ids {
            list.extend_from_slice(&crate::encode_tlv(Tag::SEQUENCE, &id.to_der()?)?);
        }
        let mut body = Vec::new();
        if let Some(name) = requestor {
            // requestorName [1] EXPLICIT GeneralName (directoryName [4]).
            let gn = crate::encode_tlv(Tag::context(4, true), name)?;
            body.extend_from_slice(&crate::encode_tlv(Tag::context(1, true), &gn)?);
        }
        body.extend_from_slice(&crate::encode_tlv(Tag::SEQUENCE, &list)?);
        let mut exts: Vec<OwnedExtension> = match &self.nonce {
            Some(n) => vec![OwnedExtension::nonce(n)?],
            None => Vec::new(),
        };
        exts.extend_from_slice(extra);
        body.extend_from_slice(&encode_exts(&exts, 2)?);
        crate::encode_tlv(Tag::SEQUENCE, &body)
    }

    /// Unsigned request.
    ///
    /// # Errors
    ///
    /// Encoding error.
    pub fn build(&self) -> Result<OcspRequest, Error> {
        let tbs = self.tbs(None)?;
        OcspRequest::from_der(crate::encode_tlv(Tag::SEQUENCE, &tbs)?)
    }

    /// Unsigned request carrying `extra` request extensions (in order, after
    /// the nonce if any): the C ABI's `OCSP_REQUEST_add_ext`,
    /// `OCSP_request_add1_nonce`.
    ///
    /// # Errors
    ///
    /// Encoding error; invalid extension OID.
    pub fn build_with_extensions(&self, extra: &[OwnedExtension]) -> Result<OcspRequest, Error> {
        let tbs = self.tbs_with(None, extra)?;
        OcspRequest::from_der(crate::encode_tlv(Tag::SEQUENCE, &tbs)?)
    }

    /// Request signed by `signer` (`OCSP_request_sign`): `requestorName` =
    /// signer's subject, certificates attached (the signer, then `certs`).
    ///
    /// # Errors
    ///
    /// Key cannot sign; `Prohibited`; encoding error.
    pub fn sign(
        &self,
        key: &PrivateKey,
        signer: &X509,
        alg: Option<&SignatureAlgorithm>,
        certs: &[X509],
    ) -> Result<OcspRequest, Error> {
        let sc = signer.cert()?;
        let tbs = self.tbs(Some(sc.subject.raw))?;
        let alg = match alg {
            Some(a) => *a,
            None => SignatureAlgorithm::default_for(&key.public_key())?,
        };
        let sig = key.sign(&alg, &tbs)?;
        let mut list = signer.der().to_vec();
        for c in certs {
            list.extend_from_slice(c.der());
        }
        let certs_der = crate::encode_tlv(
            Tag::context(0, true),
            &crate::encode_tlv(Tag::SEQUENCE, &list)?,
        )?;
        let sig_seq = der::to_vec(&Constructed {
            tag: Tag::SEQUENCE,
            items: &[
                &Raw(&alg.to_der()?),
                &BitStringOctets(&sig),
                &Raw(&certs_der),
            ],
        })?;
        let opt = crate::encode_tlv(Tag::context(0, true), &sig_seq)?;
        OcspRequest::from_der(crate::encode_tlv(Tag::SEQUENCE, &[tbs, opt].concat())?)
    }
}

/// Responder identity (`ResponderID`).
#[derive(Clone, Debug)]
pub enum ResponderId<'a> {
    /// `byName [1]`.
    ByName(Name<'a>),
    /// `byKey [2]`: SHA-1 of the responder's public key.
    ByKey(&'a [u8]),
}

/// Certificate status (`CertStatus`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertStatus {
    /// `good`.
    Good,
    /// `revoked`: date and reason.
    Revoked {
        /// `revocationTime`.
        time: Time,
        /// `revocationReason`.
        reason: Option<i64>,
    },
    /// `unknown`.
    Unknown,
}

impl CertStatus {
    /// Label (`OCSP_cert_status_str`).
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Good => "good",
            Self::Revoked { .. } => "revoked",
            Self::Unknown => "unknown",
        }
    }
}

/// Response for one certificate (`SingleResponse`).
#[derive(Clone, Debug)]
pub struct SingleResponse<'a> {
    /// Target certificate.
    pub cert_id: CertId,
    /// Status.
    pub status: CertStatus,
    /// `thisUpdate`.
    pub this_update: Time,
    /// `nextUpdate`.
    pub next_update: Option<Time>,
    /// `singleExtensions`.
    pub extensions: Vec<Extension<'a>>,
}

/// Parsed `BasicOCSPResponse`.
#[derive(Clone, Debug)]
pub struct BasicResponse<'a> {
    /// `ResponseData` (full encoding, signed).
    pub tbs: &'a [u8],
    /// Version (0: v1).
    pub version: u64,
    /// Responder.
    pub responder: ResponderId<'a>,
    /// `producedAt`.
    pub produced_at: Time,
    /// Responses.
    pub responses: Vec<SingleResponse<'a>>,
    /// `responseExtensions`.
    pub extensions: Vec<Extension<'a>>,
    /// Signature algorithm.
    pub signature_algorithm: AlgorithmIdentifier<'a>,
    /// Signature.
    pub signature: &'a [u8],
    /// Attached certificates.
    pub certs: Vec<X509>,
}

/// GeneralizedTime (next element).
fn read_gentime(r: &mut Reader<'_>) -> Result<Time, Error> {
    let t = r.read(Tag::GENERALIZED_TIME)?;
    Ok(Time::from_tlv(&t)?)
}

impl<'a> BasicResponse<'a> {
    /// Parses a DER `BasicOCSPResponse`.
    ///
    /// # Errors
    ///
    /// Invalid DER; version other than v1; duplicate extension.
    pub fn parse(der: &'a [u8]) -> Result<Self, Error> {
        let mut r = Reader::new(der);
        let mut outer = r.sequence()?;
        r.finish()?;
        let tbs_t = outer.read(Tag::SEQUENCE)?;
        let signature_algorithm = AlgorithmIdentifier::read(&mut outer)?;
        let signature = outer
            .bit_string()?
            .as_octets()
            .ok_or(Error::Format(formats_store::Error::SignatureInvalid))?;
        let certs = read_certs(&mut outer)?;
        outer.finish()?;
        let mut t = outer.enter(&tbs_t)?;
        let version = read_v1(&mut t)?;
        let responder = if let Some(mut n) = t.explicit(1)? {
            let name = Name::read(&mut n)?;
            n.finish()?;
            ResponderId::ByName(name)
        } else if let Some(mut k) = t.explicit(2)? {
            let h = k.octet_string()?;
            k.finish()?;
            ResponderId::ByKey(h)
        } else {
            return Err(Error::InvalidName);
        };
        let produced_at = read_gentime(&mut t)?;
        let mut list = t.sequence()?;
        let mut responses = Vec::new();
        while !list.is_empty() {
            let mut s = list.sequence()?;
            let cert_id = CertId::read(&mut s)?;
            let st = s.read_tlv()?;
            let status = match st.tag.0 {
                0x80 if st.value.is_empty() => CertStatus::Good,
                0x82 if st.value.is_empty() => CertStatus::Unknown,
                0xA1 => {
                    let mut ri = s.enter(&st)?;
                    let time = read_gentime(&mut ri)?;
                    let reason = match ri.explicit(0)? {
                        Some(mut e) => {
                            let v = e.read(Tag::ENUMERATED)?;
                            e.finish()?;
                            Some(v.as_integer()?.to_i64()?)
                        }
                        None => None,
                    };
                    ri.finish()?;
                    CertStatus::Revoked { time, reason }
                }
                _ => return Err(Error::InvalidExtension),
            };
            let this_update = read_gentime(&mut s)?;
            let next_update = match s.explicit(0)? {
                Some(mut n) => {
                    let v = read_gentime(&mut n)?;
                    n.finish()?;
                    Some(v)
                }
                None => None,
            };
            let extensions = read_exts(&mut s, 1)?;
            s.finish()?;
            responses.push(SingleResponse {
                cert_id,
                status,
                this_update,
                next_update,
                extensions,
            });
        }
        let extensions = read_exts(&mut t, 1)?;
        t.finish()?;
        Ok(Self {
            tbs: tbs_t.raw,
            version,
            responder,
            produced_at,
            responses,
            extensions,
            signature_algorithm,
            signature,
            certs,
        })
    }

    /// `OCSP_resp_find_status`: first response for `id`.
    #[must_use]
    pub fn find_status(&self, id: &CertId) -> Option<&SingleResponse<'a>> {
        self.responses.iter().find(|s| id.matches(&s.cert_id))
    }

    /// Value of the nonce extension, if present.
    #[must_use]
    pub fn nonce(&self) -> Option<&'a [u8]> {
        self.extensions
            .iter()
            .find(|e| e.oid == ocsp_oids::NONCE)
            .map(|e| e.value)
    }

    /// Verifies the signature with `key` (`OCSP_BASICRESP_verify`).
    ///
    /// # Errors
    ///
    /// Invalid signature; `Prohibited`.
    pub fn verify_signature(&self, key: &PublicKey) -> Result<(), Error> {
        verify_signed(&self.signature_algorithm, self.tbs, self.signature, key)
    }
}

/// Owned OCSP response (DER).
#[derive(Clone, PartialEq, Eq)]
pub struct OcspResponse {
    /// DER encoding.
    der: Vec<u8>,
}

impl core::fmt::Debug for OcspResponse {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "OcspResponse({} bytes)", self.der.len())
    }
}

impl OcspResponse {
    /// Takes ownership of a DER response after parsing it.
    ///
    /// # Errors
    ///
    /// As [`Response::parse`].
    pub fn from_der(der: Vec<u8>) -> Result<Self, Error> {
        Response::parse(&der)?;
        Ok(Self { der })
    }

    /// Error response without `responseBytes` (`OCSP_response_create`).
    ///
    /// # Errors
    ///
    /// Encoding error.
    pub fn error(status: u8) -> Result<Self, Error> {
        let st = crate::encode_tlv(Tag::ENUMERATED, &[status])?;
        Self::from_der(crate::encode_tlv(Tag::SEQUENCE, &st)?)
    }

    /// DER encoding.
    #[must_use]
    pub fn der(&self) -> &[u8] {
        &self.der
    }

    /// Parsed view.
    ///
    /// # Errors
    ///
    /// None in practice.
    pub fn response(&self) -> Result<Response<'_>, Error> {
        Response::parse(&self.der)
    }
}

/// Parsed OCSP response.
#[derive(Clone, Debug)]
pub struct Response<'a> {
    /// `responseStatus`.
    pub status: u8,
    /// `responseType` if `responseBytes` is present.
    pub response_type: Option<ObjectIdentifier<'a>>,
    /// Basic response (`id-pkix-ocsp-basic`).
    pub basic: Option<BasicResponse<'a>>,
}

impl<'a> Response<'a> {
    /// Parses a DER response (types other than `basic` are kept unparsed, as
    /// `OCSP_RESPONSE_print` does).
    ///
    /// # Errors
    ///
    /// Invalid DER; invalid basic response.
    pub fn parse(der: &'a [u8]) -> Result<Self, Error> {
        let mut r = Reader::new(der);
        let mut s = r.sequence()?;
        r.finish()?;
        let st = s.read(Tag::ENUMERATED)?;
        let status = match st.value {
            [v] if *v < 0x80 => *v,
            _ => return Err(Error::Format(formats_store::Error::InvalidAttribute)),
        };
        let (mut response_type, mut basic) = (None, None);
        if let Some(mut b) = s.explicit(0)? {
            let mut rb = b.sequence()?;
            b.finish()?;
            let ty = rb.oid()?;
            let body = rb.octet_string()?;
            rb.finish()?;
            if ty == ocsp_oids::BASIC {
                basic = Some(BasicResponse::parse(body)?);
            }
            response_type = Some(ty);
        }
        s.finish()?;
        Ok(Self {
            status,
            response_type,
            basic,
        })
    }
}

/// Response to produce for one certificate.
#[derive(Clone, Debug)]
pub struct SingleResponseSpec {
    /// Target certificate.
    pub cert_id: CertId,
    /// Status.
    pub status: CertStatus,
    /// `thisUpdate`.
    pub this_update: Time,
    /// `nextUpdate`.
    pub next_update: Option<Time>,
    /// `singleExtensions`.
    pub extensions: Vec<OwnedExtension>,
}

/// Signed basic response builder (`OCSP_basic_sign`).
#[derive(Clone, Debug, Default)]
pub struct ResponseBuilder {
    /// Responses.
    pub responses: Vec<SingleResponseSpec>,
    /// `responseExtensions` (e.g. nonce copied from the request).
    pub extensions: Vec<OwnedExtension>,
    /// `ResponderID` by key (`OCSP_RESPID_KEY`) rather than by name.
    pub by_key: bool,
    /// Include no certificates (`OCSP_NOCERTS`).
    pub no_certs: bool,
    /// Certificates attached in addition to the signer.
    pub other_certs: Vec<X509>,
    /// `producedAt` (system clock if absent).
    pub produced_at: Option<Time>,
}

/// GeneralizedTime DER.
fn gentime(t: Time) -> Result<Vec<u8>, Error> {
    Ok(der::to_vec(&t.generalized_time())?)
}

impl ResponseBuilder {
    /// Copies the nonce of a request (`OCSP_copy_nonce`).
    pub fn copy_nonce(&mut self, req: &Request<'_>) {
        if let Some(e) = req.extensions.iter().find(|e| e.oid == ocsp_oids::NONCE) {
            self.extensions.push(OwnedExtension::from_ext(e));
        }
    }

    /// Signs the response with `key` / `signer` and wraps it in a `successful`
    /// response.
    ///
    /// # Errors
    ///
    /// Key does not match the certificate; `Prohibited`; encoding.
    pub fn sign(
        &self,
        key: &PrivateKey,
        signer: &X509,
        alg: Option<&SignatureAlgorithm>,
    ) -> Result<OcspResponse, Error> {
        let sc = signer.cert()?;
        if key.public_key().to_der()? != sc.spki {
            return Err(Error::Format(formats_store::Error::InvalidKey));
        }
        let responder = if self.by_key {
            let spki = SubjectPublicKeyInfo::parse(sc.spki)?;
            // SHA-1: exception §1.11, case 3 (`ResponderID` by key,
            // mandated by RFC 6960 §4.2.1).
            let h = crypto_core::sha1_id::sha1_identifier(
                crypto_core::sha1_id::Sha1Use::Ocsp,
                &[spki.public_key.raw_bytes()],
            );
            crate::encode_tlv(Tag::context(2, true), &der::to_vec(&OctetString(&h))?)?
        } else {
            crate::encode_tlv(Tag::context(1, true), sc.subject.raw)?
        };
        let produced = match self.produced_at {
            Some(t) => t,
            None => Time::now()?,
        };
        let mut list = Vec::new();
        for s in &self.responses {
            let status = match s.status {
                CertStatus::Good => vec![0x80, 0x00],
                CertStatus::Unknown => vec![0x82, 0x00],
                CertStatus::Revoked { time, reason } => {
                    let mut body = gentime(time)?;
                    if let Some(r) = reason {
                        let e = crate::encode_tlv(
                            Tag::ENUMERATED,
                            &[u8::try_from(r).map_err(|_| Error::InvalidExtension)?],
                        )?;
                        body.extend_from_slice(&crate::encode_tlv(Tag::context(0, true), &e)?);
                    }
                    crate::encode_tlv(Tag::context(1, true), &body)?
                }
            };
            let mut body = s.cert_id.to_der()?;
            body.extend_from_slice(&status);
            body.extend_from_slice(&gentime(s.this_update)?);
            if let Some(n) = s.next_update {
                body.extend_from_slice(&crate::encode_tlv(Tag::context(0, true), &gentime(n)?)?);
            }
            body.extend_from_slice(&encode_exts(&s.extensions, 1)?);
            list.extend_from_slice(&crate::encode_tlv(Tag::SEQUENCE, &body)?);
        }
        let mut tbs = responder;
        tbs.extend_from_slice(&gentime(produced)?);
        tbs.extend_from_slice(&crate::encode_tlv(Tag::SEQUENCE, &list)?);
        tbs.extend_from_slice(&encode_exts(&self.extensions, 1)?);
        let tbs = crate::encode_tlv(Tag::SEQUENCE, &tbs)?;
        let alg = match alg {
            Some(a) => *a,
            None => SignatureAlgorithm::default_for(&key.public_key())?,
        };
        let sig = key.sign(&alg, &tbs)?;
        let mut certs = Vec::new();
        if !self.no_certs {
            certs.extend_from_slice(signer.der());
            for c in &self.other_certs {
                certs.extend_from_slice(c.der());
            }
        }
        let mut basic = tbs;
        basic.extend_from_slice(&alg.to_der()?);
        basic.extend_from_slice(&der::to_vec(&BitStringOctets(&sig))?);
        if !self.no_certs {
            basic.extend_from_slice(&crate::encode_tlv(
                Tag::context(0, true),
                &crate::encode_tlv(Tag::SEQUENCE, &certs)?,
            )?);
        }
        let basic = crate::encode_tlv(Tag::SEQUENCE, &basic)?;
        let rb = der::to_vec(&Constructed {
            tag: Tag::SEQUENCE,
            items: &[&ocsp_oids::BASIC, &OctetString(&basic)],
        })?;
        let mut body = crate::encode_tlv(Tag::ENUMERATED, &[status::SUCCESSFUL])?;
        body.extend_from_slice(&crate::encode_tlv(Tag::context(0, true), &rb)?);
        OcspResponse::from_der(crate::encode_tlv(Tag::SEQUENCE, &body)?)
    }
}

/// `OCSP_response_create(status, bs)`: response with `status` and, if
/// `from` (a DER `OCSPResponse`) is given, its `responseBytes` copied
/// unchanged.
///
/// # Errors
///
/// Invalid `from`; encoding error.
pub fn response_create(status: u8, from: Option<&[u8]>) -> Result<OcspResponse, Error> {
    let mut body = crate::encode_tlv(Tag::ENUMERATED, &[status])?;
    if let Some(d) = from {
        let mut r = Reader::new(d);
        let mut s = r.sequence()?;
        s.read(Tag::ENUMERATED)?;
        if let Some(t) = s.read_optional(Tag::context(0, true))? {
            body.extend_from_slice(t.raw);
        }
    }
    OcspResponse::from_der(crate::encode_tlv(Tag::SEQUENCE, &body)?)
}

/// `OCSP_check_nonce(req, bs)`: 1 equal nonces, 2 no nonce, 3 nonce only in
/// the response, -1 nonce missing from the response, 0 different nonces.
#[must_use]
pub fn check_nonce(req: &Request<'_>, bs: &BasicResponse<'_>) -> i32 {
    match (req.nonce(), bs.nonce()) {
        (None, None) => 2,
        (Some(_), None) => -1,
        (None, Some(_)) => 3,
        (Some(a), Some(b)) => i32::from(a == b),
    }
}

/// Freshness error (`OCSP_check_validity`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValidityError {
    /// `OCSP_R_STATUS_NOT_YET_VALID`.
    NotYetValid,
    /// `OCSP_R_STATUS_TOO_OLD`.
    TooOld,
    /// `OCSP_R_STATUS_EXPIRED`.
    Expired,
    /// `OCSP_R_NEXTUPDATE_BEFORE_THISUPDATE`.
    NextUpdateBeforeThisUpdate,
}

/// `OCSP_check_validity(thisupd, nextupd, nsec, maxsec)` at time `now`:
/// tolerance of `nsec` seconds, maximum age `maxsec` (negative: unlimited).
///
/// # Errors
///
/// [`ValidityError`].
pub fn check_validity(
    this_update: Time,
    next_update: Option<Time>,
    now: i64,
    nsec: i64,
    maxsec: i64,
) -> Result<(), ValidityError> {
    let nsec = nsec.max(0);
    let this = this_update.unix();
    if this > now.saturating_add(nsec) {
        return Err(ValidityError::NotYetValid);
    }
    if maxsec >= 0 && this < now.saturating_sub(maxsec) {
        return Err(ValidityError::TooOld);
    }
    if let Some(n) = next_update {
        let next = n.unix();
        if next < now.saturating_sub(nsec) {
            return Err(ValidityError::Expired);
        }
        if next < this {
            return Err(ValidityError::NextUpdateBeforeThisUpdate);
        }
    }
    Ok(())
}

/// `OCSP_basic_verify` flags (`OCSP_NO*`, `OCSP_TRUSTOTHER`,
/// `OCSP_PARTIAL_CHAIN`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct OcspVerifyFlags {
    /// `OCSP_NOINTERN`: ignore the response's certificates when looking for the
    /// signer.
    pub nointern: bool,
    /// `OCSP_NOSIGS`: do not verify the signature.
    pub nosigs: bool,
    /// `OCSP_NOVERIFY`: do not verify the signer's chain.
    pub noverify: bool,
    /// `OCSP_NOCHAIN`: do not use the attached certificates for the chain.
    pub nochain: bool,
    /// `OCSP_NOCHECKS`: do not check the signer's authorization.
    pub nochecks: bool,
    /// `OCSP_NOEXPLICIT`.
    pub noexplicit: bool,
    /// `OCSP_TRUSTOTHER`: a signer found among the supplied certificates is
    /// trusted.
    pub trust_other: bool,
    /// `OCSP_PARTIAL_CHAIN`.
    pub partial_chain: bool,
}

/// `OCSP_basic_verify` failure (`OCSP_R_*` reason or chain error).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OcspVerifyError {
    /// `OCSP_R_SIGNER_CERTIFICATE_NOT_FOUND`.
    SignerNotFound,
    /// `OCSP_R_NO_SIGNER_KEY`.
    NoSignerKey,
    /// `OCSP_R_SIGNATURE_FAILURE`.
    SignatureFailure,
    /// `OCSP_R_CERTIFICATE_VERIFY_ERROR` (chain code).
    CertificateVerify(VerifyError),
    /// `OCSP_R_RESPONSE_CONTAINS_NO_REVOCATION_DATA`.
    NoRevocationData,
    /// `OCSP_R_UNKNOWN_MESSAGE_DIGEST`.
    UnknownDigest,
    /// `OCSP_R_MISSING_OCSPSIGNING_USAGE` then `OCSP_R_ROOT_CA_NOT_TRUSTED`:
    /// signer not authorized.
    NotAuthorized,
}

/// SHA-1 of a certificate's public key (`X509_pubkey_digest`).
fn pubkey_sha1(c: &Certificate<'_>) -> Option<Vec<u8>> {
    let spki = SubjectPublicKeyInfo::parse(c.spki).ok()?;
    // SHA-1: exception §1.11, case 3 (`ResponderID` by key, RFC 6960).
    Some(
        crypto_core::sha1_id::sha1_identifier(
            crypto_core::sha1_id::Sha1Use::Ocsp,
            &[spki.public_key.raw_bytes()],
        )
        .to_vec(),
    )
}

/// `ocsp_find_signer_sk`.
fn find_signer(certs: &[X509], rid: &ResponderId<'_>) -> Option<X509> {
    certs
        .iter()
        .find(|x| {
            let Ok(c) = x.cert() else { return false };
            match rid {
                ResponderId::ByName(n) => {
                    crate::display::name_canonical(&c.subject).ok()
                        == crate::display::name_canonical(n).ok()
                }
                ResponderId::ByKey(h) => h.len() == 20 && pubkey_sha1(&c).as_deref() == Some(h),
            }
        })
        .cloned()
}

/// `ocsp_match_issuerid(cert, cid, sresp)`: 1 match, 0 no match, -1
/// unknown hash.
fn match_issuerid(cert: &X509, cid: Option<&CertId>, bs: &BasicResponse<'_>) -> i32 {
    let Ok(c) = cert.cert() else { return -1 };
    match cid {
        Some(id) => {
            let Some(md) = id.digest() else { return -1 };
            let len = md.len();
            if id.name_hash.len() != len || id.key_hash.len() != len {
                return 0;
            }
            let Ok(nh) = md.hash(c.subject.raw) else {
                return -1;
            };
            if nh != id.name_hash {
                return 0;
            }
            let Some(spki) = SubjectPublicKeyInfo::parse(c.spki).ok() else {
                return -1;
            };
            match md.hash(spki.public_key.raw_bytes()) {
                Ok(kh) => i32::from(kh == id.key_hash),
                Err(_) => -1,
            }
        }
        None => {
            for s in &bs.responses {
                let r = match_issuerid(cert, Some(&s.cert_id), bs);
                if r <= 0 {
                    return r;
                }
            }
            1
        }
    }
}

/// `ocsp_check_issuer(bs, chain)`: 1 authorized, 0 not authorized, -1
/// error.
fn check_issuer(bs: &BasicResponse<'_>, chain: &[X509]) -> Result<i32, OcspVerifyError> {
    let Some(first) = bs.responses.first() else {
        return Err(OcspVerifyError::NoRevocationData);
    };
    // `ocsp_check_ids`: a single issuer for all responses?
    let mut caid = Some(&first.cert_id);
    for s in bs.responses.iter().skip(1) {
        if !first.cert_id.issuer_eq(&s.cert_id) {
            if s.cert_id.hash_oid != first.cert_id.hash_oid {
                caid = None;
                break;
            }
            return Ok(0);
        }
    }
    let Some(signer) = chain.first() else {
        return Ok(-1);
    };
    if let Some(sca) = chain.get(1) {
        let r = match_issuerid(sca, caid, bs);
        if r < 0 {
            return Err(OcspVerifyError::UnknownDigest);
        }
        if r != 0 {
            let delegated = signer
                .cert()
                .ok()
                .and_then(|c| {
                    c.ext_key_usage()
                        .ok()
                        .flatten()
                        .map(|l| l.iter().any(|o| *o == crate::extension::oids::OCSP_SIGNING))
                })
                .unwrap_or(false);
            return Ok(i32::from(delegated));
        }
    }
    match match_issuerid(signer, caid, bs) {
        r if r < 0 => Err(OcspVerifyError::UnknownDigest),
        r => Ok(r),
    }
}

/// `OCSP_basic_verify(bs, certs, store, flags)`; `params`: store
/// verification parameters (time, flags), the default purpose being
/// `ocsphelper`.
///
/// # Errors
///
/// [`OcspVerifyError`].
pub fn basic_verify(
    bs: &BasicResponse<'_>,
    certs: &[X509],
    store: &TrustStore,
    params: &VerifyParams,
    flags: OcspVerifyFlags,
) -> Result<(), OcspVerifyError> {
    let (signer, from_supplied) = match find_signer(certs, &bs.responder) {
        Some(s) => (s, true),
        None if !flags.nointern => match find_signer(&bs.certs, &bs.responder) {
            Some(s) => (s, false),
            None => return Err(OcspVerifyError::SignerNotFound),
        },
        None => return Err(OcspVerifyError::SignerNotFound),
    };
    let noverify = flags.noverify || (from_supplied && flags.trust_other);
    if !flags.nosigs {
        let key = signer
            .cert()
            .ok()
            .and_then(|c| c.public_key().ok())
            .ok_or(OcspVerifyError::NoSignerKey)?;
        bs.verify_signature(&key)
            .map_err(|_| OcspVerifyError::SignatureFailure)?;
    }
    if noverify {
        return Ok(());
    }
    let mut untrusted: Vec<X509> = Vec::new();
    if !flags.nochain {
        untrusted.extend(bs.certs.iter().cloned());
        for c in certs {
            if !untrusted.iter().any(|u| u.der() == c.der()) {
                untrusted.push(c.clone());
            }
        }
    }
    let mut p = params.clone();
    if p.purpose.is_none() {
        p.purpose = Some(Purpose::OcspHelper);
    }
    if flags.partial_chain {
        p.flags.partial_chain = true;
    }
    let nocheck = signer
        .cert()
        .ok()
        .is_some_and(|c| c.extension(ocsp_oids::NOCHECK).is_some());
    if nocheck {
        p.flags.crl_check = false;
    }
    let res = verify::verify(&signer, &untrusted, store, &p);
    if !res.is_valid() {
        return Err(OcspVerifyError::CertificateVerify(res.error));
    }
    if flags.nochecks {
        return Ok(());
    }
    match check_issuer(bs, &res.chain)? {
        1 => Ok(()),
        // No authorization through auxiliary trust settings: failure, with or
        // without OCSP_NOEXPLICIT.
        _ => Err(OcspVerifyError::NotAuthorized),
    }
}

/// Oid → identifier (to compare a parsed OID with a constant).
#[must_use]
pub fn is_oid(o: ObjectIdentifier<'_>, c: Oid) -> bool {
    o == c
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_create_status_only() {
        // Status only.
        let r = response_create(3, None).unwrap();
        assert_eq!(r.der(), &[0x30, 0x03, 0x0A, 0x01, 0x03]);
        // `from` must be an OCSPResponse.
        assert!(response_create(0, Some(&[0x04, 0x00])).is_err());
    }

    #[test]
    fn validity_windows() {
        let t = |s| Time::from_unix(s).unwrap();
        assert!(check_validity(t(1000), Some(t(2000)), 1500, 0, -1).is_ok());
        assert_eq!(
            check_validity(t(1000), None, 900, 0, -1),
            Err(ValidityError::NotYetValid)
        );
        assert!(check_validity(t(1000), None, 900, 300, -1).is_ok());
        assert_eq!(
            check_validity(t(1000), Some(t(2000)), 2500, 0, -1),
            Err(ValidityError::Expired)
        );
        assert_eq!(
            check_validity(t(1000), None, 5000, 0, 100),
            Err(ValidityError::TooOld)
        );
        assert_eq!(
            check_validity(t(1000), Some(t(900)), 950, 300, -1),
            Err(ValidityError::NextUpdateBeforeThisUpdate)
        );
    }
}
