//! Byte-exact view of a certificate for the experimental drafts: every
//! `TBSCertificate` field as its full DER element, so that it can be copied
//! into another structure (MTC log entry, reconstructed delta certificate)
//! without re-encoding.
//!
//! The certificate is first parsed by [`Certificate::parse`] (structure,
//! extension uniqueness, signature algorithm consistency), then walked a
//! second time here. On top of that parse, the walk refuses the two non-DER
//! forms tolerated for OpenSSL compatibility: an explicitly encoded v1
//! version and an explicit `critical FALSE`. Both drafts rely on the DER
//! encoding being unique (MTC draft-09 §12.6; chameleon draft-07 §4.2).

use formats_store::der::{Reader, Tag, Tlv};
use formats_store::oid::ObjectIdentifier;

use crate::{Certificate, Error};

/// One extension, with its full encoding.
#[derive(Clone, Copy, Debug)]
pub(crate) struct RawExtension<'a> {
    /// `extnID`.
    pub(crate) oid: ObjectIdentifier<'a>,
    /// `critical` (DER: absent means `FALSE`).
    pub(crate) critical: bool,
    /// Content of the `extnValue` OCTET STRING.
    pub(crate) value: &'a [u8],
    /// Full `Extension` element.
    pub(crate) raw: &'a [u8],
}

impl<'a> RawExtension<'a> {
    /// Reads one `Extension`; refuses an explicit `critical FALSE` (not DER).
    pub(crate) fn read(r: &mut Reader<'a>) -> Result<Self, Error> {
        let t = r.read(Tag::SEQUENCE)?;
        let mut s = r.enter(&t)?;
        let oid = s.oid()?;
        let critical = match s.read_optional(Tag::BOOLEAN)? {
            Some(b) if b.value == [0xFF] => true,
            Some(_) => return Err(Error::InvalidExtension),
            None => false,
        };
        let value = s.octet_string()?;
        s.finish()?;
        Ok(Self {
            oid,
            critical,
            value,
            raw: t.raw,
        })
    }

    /// Reads a non-empty `Extensions` SEQUENCE (`SIZE (1..MAX)`, RFC 5280)
    /// without duplicate types.
    pub(crate) fn read_list(r: &mut Reader<'a>) -> Result<Vec<Self>, Error> {
        let mut list = r.sequence()?;
        let mut out: Vec<Self> = Vec::new();
        while !list.is_empty() {
            let e = Self::read(&mut list)?;
            if out.iter().any(|x| x.oid == e.oid) {
                return Err(Error::DuplicateExtension);
            }
            out.push(e);
        }
        if out.is_empty() {
            return Err(Error::InvalidExtension);
        }
        Ok(out)
    }
}

/// `TBSCertificate` fields as full DER elements.
#[derive(Clone, Debug)]
pub(crate) struct RawTbs<'a> {
    /// `[0] EXPLICIT Version` element, absent for v1 (DER default).
    pub(crate) version: Option<&'a [u8]>,
    /// `serialNumber` INTEGER element.
    pub(crate) serial: Tlv<'a>,
    /// `signature` AlgorithmIdentifier element.
    pub(crate) signature: &'a [u8],
    /// `issuer` Name element.
    pub(crate) issuer: &'a [u8],
    /// `validity` SEQUENCE element.
    pub(crate) validity: &'a [u8],
    /// `subject` Name element.
    pub(crate) subject: &'a [u8],
    /// `subjectPublicKeyInfo` element.
    pub(crate) spki: &'a [u8],
    /// `algorithm` element of the SubjectPublicKeyInfo.
    pub(crate) spki_algorithm: &'a [u8],
    /// `[1] IMPLICIT issuerUniqueID` element.
    pub(crate) issuer_uid: Option<&'a [u8]>,
    /// `[2] IMPLICIT subjectUniqueID` element.
    pub(crate) subject_uid: Option<&'a [u8]>,
    /// `[3] EXPLICIT Extensions` element.
    pub(crate) extensions_raw: Option<&'a [u8]>,
    /// Extensions, in encoding order.
    pub(crate) extensions: Vec<RawExtension<'a>>,
}

impl<'a> RawTbs<'a> {
    /// Walks the `TBSCertificate` element `tbs_t` read from `parent`.
    fn from_tlv(parent: &Reader<'a>, tbs_t: &Tlv<'a>) -> Result<Self, Error> {
        let mut t = parent.enter(tbs_t)?;
        let version = t.read_optional(Tag::context(0, true))?.map(|v| v.raw);
        let serial = t.read(Tag::INTEGER)?;
        let signature = t.read(Tag::SEQUENCE)?.raw;
        let issuer = t.read(Tag::SEQUENCE)?.raw;
        let validity = t.read(Tag::SEQUENCE)?.raw;
        let subject = t.read(Tag::SEQUENCE)?.raw;
        let spki_t = t.read(Tag::SEQUENCE)?;
        let spki_algorithm = {
            let mut s = t.enter(&spki_t)?;
            s.read(Tag::SEQUENCE)?.raw
        };
        let issuer_uid = t.read_optional(Tag::context(1, false))?.map(|u| u.raw);
        let subject_uid = t.read_optional(Tag::context(2, false))?.map(|u| u.raw);
        let (extensions_raw, extensions) = match t.read_optional(Tag::context(3, true))? {
            Some(e) => {
                let mut inner = t.enter(&e)?;
                let list = RawExtension::read_list(&mut inner)?;
                inner.finish()?;
                (Some(e.raw), list)
            }
            None => (None, Vec::new()),
        };
        t.finish()?;
        Ok(Self {
            version,
            serial,
            signature,
            issuer,
            validity,
            subject,
            spki: spki_t.raw,
            spki_algorithm,
            issuer_uid,
            subject_uid,
            extensions_raw,
            extensions,
        })
    }

    /// Walks a standalone `TBSCertificate` built by this crate (CA side of
    /// the experimental drafts): the same walk as for a received
    /// certificate, so both sides derive identical bytes.
    pub(crate) fn parse(tbs_der: &'a [u8]) -> Result<Self, Error> {
        let mut r = Reader::new(tbs_der);
        let t = r.read(Tag::SEQUENCE)?;
        r.finish()?;
        Self::from_tlv(&r, &t)
    }
}

/// Certificate: structural parse plus byte-exact fields.
#[derive(Clone, Debug)]
pub(crate) struct RawCert<'a> {
    /// Structural parse (strict DER, RFC 5280 consistency).
    pub(crate) cert: Certificate<'a>,
    /// `TBSCertificate` fields.
    pub(crate) tbs: RawTbs<'a>,
    /// `signatureValue` BIT STRING element.
    pub(crate) signature_value: &'a [u8],
}

impl<'a> RawCert<'a> {
    /// Parses `der` (one certificate, nothing after it).
    pub(crate) fn parse(der: &'a [u8]) -> Result<Self, Error> {
        let cert = Certificate::parse(der)?;
        if cert.explicit_v1 {
            return Err(Error::InvalidVersion);
        }
        let mut top = Reader::new(der);
        let mut c = top.sequence()?;
        top.finish()?;
        let tbs_t = c.read(Tag::SEQUENCE)?;
        // Outer signatureAlgorithm: equal to the inner one (checked by the
        // structural parse).
        c.read(Tag::SEQUENCE)?;
        let signature_value = c.read(Tag::BIT_STRING)?.raw;
        c.finish()?;
        let tbs = RawTbs::from_tlv(&c, &tbs_t)?;
        Ok(Self {
            cert,
            tbs,
            signature_value,
        })
    }
}
