//! Certificate revocation lists (CRL v1/v2, RFC 5280 §5): strict parsing,
//! signature verification, CRL and entry extensions, revoked-certificate
//! lookup.
//!
//! ```text
//! CertificateList ::= SEQUENCE { tbsCertList TBSCertList,
//!     signatureAlgorithm AlgorithmIdentifier, signatureValue BIT STRING }
//! TBSCertList ::= SEQUENCE { version Version OPTIONAL (v2),
//!     signature AlgorithmIdentifier, issuer Name, thisUpdate Time,
//!     nextUpdate Time OPTIONAL,
//!     revokedCertificates SEQUENCE OF SEQUENCE { userCertificate
//!         CertificateSerialNumber, revocationDate Time,
//!         crlEntryExtensions Extensions OPTIONAL } OPTIONAL,
//!     crlExtensions [0] EXPLICIT Extensions OPTIONAL }
//! ```
//!
//! ## Guarantees and compatibility choices (decisions.md §1.1, §1.7)
//!
//! - **Strict DER**; version v1 (absent) or v2; CRL or entry extensions only
//!   in v2; inner algorithm equal to the outer one; no duplicate extension.
//!   **v1 CRLs are read and used for revocation** like OpenSSL (RFC 5280
//!   §5.1.2.1 only requires v2 when extensions are present): a v1 CRL has no
//!   `authorityKeyIdentifier`, `cRLNumber` nor `issuingDistributionPoint`,
//!   so it is matched by issuer name and covers all reasons. The
//!   specification's "CRL v2" denotes the supported feature set, not a
//!   rejection of v1.
//! - Extensions that OpenSSL interprets at parse time (`x_crl.c`) are decoded
//!   immediately and **any invalid form rejects the CRL**:
//!   `issuingDistributionPoint`, `cRLNumber`, `deltaCRLIndicator` (requires
//!   `cRLNumber`), `authorityKeyIdentifier`, and per entry
//!   `certificateIssuer` (requires an indirect CRL), `reasonCode`,
//!   `invalidityDate`. OpenSSL also rejects the first three but only flags
//!   the others as invalid; the deviation removes ambiguous CRLs (§1.7
//!   item 5).
//! - The issuer of each entry of an indirect CRL is the one of the last
//!   `certificateIssuer` extension seen (RFC 5280 §5.3.3).
//! - Certificate lookup: serial number **and** issuer (indirect CRLs), like
//!   `X509_CRL_get0_by_cert`.
//!
//! Validation: module tests; `tests/crl_oracles.rs` (`openssl ca` CRLs
//! re-read: fields, `crl -text`, fingerprints, hash, signatures; revocation
//! compared with `openssl verify -crl_check`).

use crypto_core::digest::DigestAlgorithm;
use crypto_core::sha1_id::{Sha1Use, sha1_identifier};
use formats_store::der::{Reader, Tag, Time};
use formats_store::key::PublicKey;
use formats_store::oid::Oid;
use formats_store::pem::{self, Label};
use formats_store::signature;
use formats_store::spki::AlgorithmIdentifier;

use crate::Error;
use crate::certificate::verify_signed;
use crate::extension::{AuthorityKeyId, DistributionPointName, Extension, oids};
use crate::general_name::{GeneralName, names_in};
use crate::name::Name;

/// OIDs of CRL and entry extensions.
pub mod crl_oids {
    use formats_store::oid::Oid;
    /// `cRLNumber`.
    pub const CRL_NUMBER: Oid = Oid::from_dotted("2.5.29.20");
    /// `reasonCode`.
    pub const REASON_CODE: Oid = Oid::from_dotted("2.5.29.21");
    /// `holdInstructionCode`.
    pub const HOLD_INSTRUCTION: Oid = Oid::from_dotted("2.5.29.23");
    /// `invalidityDate`.
    pub const INVALIDITY_DATE: Oid = Oid::from_dotted("2.5.29.24");
    /// `deltaCRLIndicator`.
    pub const DELTA_CRL_INDICATOR: Oid = Oid::from_dotted("2.5.29.27");
    /// `issuingDistributionPoint`.
    pub const ISSUING_DISTRIBUTION_POINT: Oid = Oid::from_dotted("2.5.29.28");
    /// `certificateIssuer`.
    pub const CERTIFICATE_ISSUER: Oid = Oid::from_dotted("2.5.29.29");
}

/// Revocation reasons (`CRLReason`, RFC 5280 §5.3.1).
pub mod reason {
    /// `unspecified`.
    pub const UNSPECIFIED: i64 = 0;
    /// `keyCompromise`.
    pub const KEY_COMPROMISE: i64 = 1;
    /// `certificateHold`.
    pub const CERTIFICATE_HOLD: i64 = 6;
    /// `removeFromCRL` (delta CRL: the certificate is no longer on hold).
    pub const REMOVE_FROM_CRL: i64 = 8;
}

/// Set of all meaningful reasons of a distribution point
/// (`CRLDP_ALL_REASONS`: bits 1 to 8 of `ReasonFlags`).
pub const ALL_REASONS: u16 = 0x1FE;

/// Reads `ReasonFlags` into bits 0 to 8 (bit 0, `unused`, is later masked
/// by [`ALL_REASONS`]).
fn reason_flags(bits: &formats_store::der::BitString<'_>) -> u16 {
    (0..9)
        .filter(|&i| bits.bit(i))
        .fold(0u16, |a, i| a | 1 << i)
}

/// `IssuingDistributionPoint` (RFC 5280 §5.2.5).
#[derive(Clone, Debug, Default)]
pub struct IssuingDistributionPoint<'a> {
    /// `distributionPoint [0]`.
    pub distribution_point: Option<DistributionPointName<'a>>,
    /// `onlyContainsUserCerts [1]`.
    pub only_user: bool,
    /// `onlyContainsCACerts [2]`.
    pub only_ca: bool,
    /// `onlySomeReasons [3]` (bits `ReasonFlags`).
    pub only_some_reasons: Option<u16>,
    /// `indirectCRL [4]`.
    pub indirect: bool,
    /// `onlyContainsAttributeCerts [5]`.
    pub only_attr: bool,
}

impl<'a> IssuingDistributionPoint<'a> {
    /// Decodes the extension value (`FALSE` default booleans must not be
    /// encoded, DER).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidExtension`]; invalid names.
    pub fn parse(value: &'a [u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let t = r.read(Tag::SEQUENCE).map_err(|_| Error::InvalidExtension)?;
        r.finish().map_err(|_| Error::InvalidExtension)?;
        let mut s = r.enter(&t)?;
        let mut idp = Self::default();
        if let Some(mut n) = s.explicit(0)? {
            let c = n.read_tlv()?;
            idp.distribution_point = Some(match c.tag.0 {
                0xA0 => DistributionPointName::Full(names_in(&n, &c)?),
                0xA1 => DistributionPointName::RelativeToIssuer(c.value),
                _ => return Err(Error::InvalidExtension),
            });
            n.finish()?;
        }
        let flag = |s: &mut Reader<'a>, n: u8| -> Result<bool, Error> {
            match s.read_optional(Tag::context(n, false))? {
                // DER: `DEFAULT FALSE` is never encoded.
                Some(t) if t.value == [0xFF] => Ok(true),
                Some(_) => Err(Error::InvalidExtension),
                None => Ok(false),
            }
        };
        idp.only_user = flag(&mut s, 1)?;
        idp.only_ca = flag(&mut s, 2)?;
        if let Some(b) = s.read_optional(Tag::context(3, false))? {
            let bits = b.as_bit_string().map_err(|_| Error::InvalidExtension)?;
            idp.only_some_reasons = Some(reason_flags(&bits));
        }
        idp.indirect = flag(&mut s, 4)?;
        idp.only_attr = flag(&mut s, 5)?;
        s.finish().map_err(|_| Error::InvalidExtension)?;
        Ok(idp)
    }
}

/// Entry of the revoked-certificates list.
#[derive(Clone, Debug)]
pub struct RevokedCert<'a> {
    /// Serial number (INTEGER content).
    pub serial: &'a [u8],
    /// Revocation date.
    pub revocation_date: Time,
    /// Entry extensions.
    pub extensions: Vec<Extension<'a>>,
    /// Reason (`reasonCode`), `None` if absent.
    pub reason: Option<i64>,
    /// Issuer of the revoked certificate for an indirect CRL (last
    /// `certificateIssuer` seen); `None`: the CRL issuer.
    pub issuer: Option<Vec<GeneralName<'a>>>,
}

/// Owned CRL (DER), parsed on construction.
#[derive(Clone, PartialEq, Eq)]
pub struct Crl {
    /// Full DER encoding.
    der: Vec<u8>,
}

impl core::fmt::Debug for Crl {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Crl({} bytes)", self.der.len())
    }
}

impl Crl {
    /// Takes ownership of a DER CRL after parsing it.
    ///
    /// # Errors
    ///
    /// As [`CertificateList::parse`].
    pub fn from_der(der: Vec<u8>) -> Result<Self, Error> {
        CertificateList::parse(&der)?;
        Ok(Self { der })
    }

    /// Reads the first PEM CRL (`X509 CRL`).
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] if there is no CRL block; PEM and parse errors.
    pub fn from_pem(text: &[u8]) -> Result<Self, Error> {
        Self::all_from_pem(text)?
            .into_iter()
            .next()
            .ok_or(Error::NotFound)
    }

    /// Reads all PEM CRLs of a text.
    ///
    /// # Errors
    ///
    /// PEM and parse errors of the first invalid CRL.
    pub fn all_from_pem(text: &[u8]) -> Result<Vec<Self>, Error> {
        let mut out = Vec::new();
        for block in pem::iter(text) {
            let block = block?;
            if block.label() == Label::X509Crl {
                out.push(Self::from_der(block.decode_public()?)?);
            }
        }
        Ok(out)
    }

    /// DER encoding.
    #[must_use]
    pub fn der(&self) -> &[u8] {
        &self.der
    }

    /// PEM `X509 CRL`.
    ///
    /// # Errors
    ///
    /// Encoding error.
    pub fn to_pem(&self) -> Result<String, Error> {
        Ok(pem::encode_public("X509 CRL", &self.der)?)
    }

    /// Parsed view.
    ///
    /// # Errors
    ///
    /// None in practice (parsed on construction).
    pub fn crl(&self) -> Result<CertificateList<'_>, Error> {
        CertificateList::parse(&self.der)
    }
}

/// Parsed CRL (views into the DER).
#[derive(Clone, Debug)]
pub struct CertificateList<'a> {
    /// Full encoding.
    pub der: &'a [u8],
    /// `TBSCertList` (full encoding, signed).
    pub tbs: &'a [u8],
    /// Version (0: v1, 1: v2).
    pub version: u64,
    /// Signature algorithm.
    pub signature_algorithm: AlgorithmIdentifier<'a>,
    /// Issuer.
    pub issuer: Name<'a>,
    /// `thisUpdate`.
    pub this_update: Time,
    /// `nextUpdate`.
    pub next_update: Option<Time>,
    /// Revoked certificates, in encoding order.
    pub revoked: Vec<RevokedCert<'a>>,
    /// CRL extensions.
    pub extensions: Vec<Extension<'a>>,
    /// Signature (BIT STRING content).
    pub signature: &'a [u8],
    /// `cRLNumber` (INTEGER content).
    pub crl_number: Option<&'a [u8]>,
    /// `deltaCRLIndicator`: number of the base CRL.
    pub base_crl_number: Option<&'a [u8]>,
    /// `issuingDistributionPoint`.
    pub idp: Option<IssuingDistributionPoint<'a>>,
    /// `authorityKeyIdentifier`.
    pub akid: Option<AuthorityKeyId<'a>>,
}

/// Reads an extension list without duplicates.
fn read_extensions<'a>(r: &mut Reader<'a>) -> Result<Vec<Extension<'a>>, Error> {
    let mut list = r.sequence()?;
    let mut out: Vec<Extension<'a>> = Vec::new();
    while !list.is_empty() {
        let e = Extension::read(&mut list)?;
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

/// Single positive INTEGER (`cRLNumber`, `deltaCRLIndicator`).
fn read_uint(value: &[u8]) -> Result<&[u8], Error> {
    let mut r = Reader::new(value);
    let t = r.read(Tag::INTEGER).map_err(|_| Error::InvalidExtension)?;
    r.finish().map_err(|_| Error::InvalidExtension)?;
    if t.value.first().is_some_and(|b| b & 0x80 != 0) {
        return Err(Error::InvalidExtension);
    }
    Ok(t.value)
}

impl<'a> CertificateList<'a> {
    /// Parses a DER CRL.
    ///
    /// # Errors
    ///
    /// Invalid DER; [`Error::InvalidVersion`];
    /// [`Error::SignatureAlgorithmMismatch`]; [`Error::DuplicateExtension`];
    /// [`Error::InvalidExtension`] (interpreted CRL or entry extension
    /// malformed); [`Error::InvalidName`].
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
        let version = if t.peek_tag() == Some(Tag::INTEGER) {
            // DER: v1 is represented by the absence of the field.
            if t.u64()? != 1 {
                return Err(Error::InvalidVersion);
            }
            1
        } else {
            0
        };
        let inner_alg_t = t.read(Tag::SEQUENCE)?;
        if inner_alg_t.raw != outer_alg_t.raw {
            return Err(Error::SignatureAlgorithmMismatch);
        }
        let issuer = Name::read(&mut t)?;
        let this_update = Time::read(&mut t)?;
        let next_update = match t.peek_tag() {
            Some(Tag::UTC_TIME | Tag::GENERALIZED_TIME) => Some(Time::read(&mut t)?),
            _ => None,
        };
        let mut raw_revoked = Vec::new();
        if t.peek_tag() == Some(Tag::SEQUENCE) {
            let mut list = t.sequence()?;
            while !list.is_empty() {
                let mut e = list.sequence()?;
                let serial = e.integer()?.as_bytes();
                let revocation_date = Time::read(&mut e)?;
                let extensions = if e.is_empty() {
                    Vec::new()
                } else {
                    read_extensions(&mut e)?
                };
                e.finish()?;
                raw_revoked.push((serial, revocation_date, extensions));
            }
        }
        let extensions = match t.explicit(0)? {
            Some(mut x) => {
                let v = read_extensions(&mut x)?;
                x.finish()?;
                v
            }
            None => Vec::new(),
        };
        t.finish()?;
        let any_entry_ext = raw_revoked.iter().any(|(_, _, e)| !e.is_empty());
        if version == 0 && (!extensions.is_empty() || any_entry_ext) {
            return Err(Error::InvalidVersion);
        }
        let find = |o: Oid| extensions.iter().find(|e| e.oid == o);
        let idp = find(crl_oids::ISSUING_DISTRIBUTION_POINT)
            .map(|e| IssuingDistributionPoint::parse(e.value))
            .transpose()?;
        let crl_number = find(crl_oids::CRL_NUMBER)
            .map(|e| read_uint(e.value))
            .transpose()?;
        let base_crl_number = find(crl_oids::DELTA_CRL_INDICATOR)
            .map(|e| read_uint(e.value))
            .transpose()?;
        if base_crl_number.is_some() && crl_number.is_none() {
            return Err(Error::InvalidExtension);
        }
        let akid = find(oids::AUTHORITY_KEY_ID)
            .map(|e| AuthorityKeyId::parse(e.value))
            .transpose()?;
        let indirect = idp.as_ref().is_some_and(|i| i.indirect);
        let mut revoked = Vec::with_capacity(raw_revoked.len());
        let mut current_issuer: Option<Vec<GeneralName<'a>>> = None;
        for (serial, revocation_date, extensions) in raw_revoked {
            let get = |o: Oid| extensions.iter().find(|e| e.oid == o);
            if let Some(e) = get(crl_oids::CERTIFICATE_ISSUER) {
                if !indirect {
                    return Err(Error::InvalidExtension);
                }
                current_issuer = Some(crate::general_name::parse_general_names(e.value)?);
            }
            let reason = match get(crl_oids::REASON_CODE) {
                Some(e) => {
                    let mut rr = Reader::new(e.value);
                    let t = rr.read(Tag(0x0A)).map_err(|_| Error::InvalidExtension)?;
                    rr.finish().map_err(|_| Error::InvalidExtension)?;
                    let v = t
                        .as_integer()
                        .and_then(|i| i.to_i64())
                        .map_err(|_| Error::InvalidExtension)?;
                    Some(v)
                }
                None => None,
            };
            if let Some(e) = get(crl_oids::INVALIDITY_DATE) {
                let mut rr = Reader::new(e.value);
                let t = rr
                    .read(Tag::GENERALIZED_TIME)
                    .map_err(|_| Error::InvalidExtension)?;
                rr.finish().map_err(|_| Error::InvalidExtension)?;
                Time::from_tlv(&t).map_err(|_| Error::InvalidExtension)?;
            }
            revoked.push(RevokedCert {
                serial,
                revocation_date,
                extensions,
                reason,
                issuer: current_issuer.clone(),
            });
        }
        let mut ar = Reader::new(outer_alg_t.raw);
        let signature_algorithm = AlgorithmIdentifier::read(&mut ar)?;
        Ok(Self {
            der,
            tbs: tbs_t.raw,
            version,
            signature_algorithm,
            issuer,
            this_update,
            next_update,
            revoked,
            extensions,
            signature,
            crl_number,
            base_crl_number,
            idp,
            akid,
        })
    }

    /// Verifies the CRL signature with its issuer's key.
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

    /// Fingerprint of the whole CRL (`crl -fingerprint`).
    ///
    /// # Errors
    ///
    /// Unsupported digest.
    pub fn fingerprint(&self, md: DigestAlgorithm) -> Result<Vec<u8>, Error> {
        Ok(signature::digest(md, &[self.der])?)
    }

    /// SHA-1 fingerprint of the whole CRL (`crl -fingerprint -sha1`): display
    /// and compatibility only (`docs/specs/decisions.md` §1.11, case 4).
    #[must_use]
    pub fn fingerprint_sha1(&self) -> [u8; 20] {
        // SHA-1: exception §1.11, case 4.
        sha1_identifier(Sha1Use::Fingerprint, &[self.der])
    }

    /// CRL extension of type `oid`.
    #[must_use]
    pub fn extension(&self, oid: Oid) -> Option<&Extension<'a>> {
        self.extensions.iter().find(|e| e.oid == oid)
    }

    /// Critical extension not handled by verification (anything except
    /// `issuingDistributionPoint`, `authorityKeyIdentifier` and
    /// `deltaCRLIndicator` at CRL level, `certificateIssuer` at entry level),
    /// like OpenSSL's `EXFLAG_CRITICAL`.
    #[must_use]
    pub fn has_unhandled_critical(&self) -> bool {
        let crl_level = self.extensions.iter().any(|e| {
            e.critical
                && e.oid != crl_oids::ISSUING_DISTRIBUTION_POINT
                && e.oid != oids::AUTHORITY_KEY_ID
                && e.oid != crl_oids::DELTA_CRL_INDICATOR
        });
        crl_level
            || self.revoked.iter().any(|r| {
                r.extensions
                    .iter()
                    .any(|e| e.critical && e.oid != crl_oids::CERTIFICATE_ISSUER)
            })
    }

    /// `freshestCRL` present (`EXFLAG_FRESHEST`).
    #[must_use]
    pub fn has_freshest(&self) -> bool {
        self.extension(oids::FRESHEST_CRL).is_some()
    }

    /// Entry revoking the certificate with serial `serial` issued by
    /// `issuer_canon` (canonical form of the certificate's issuer name), like
    /// `X509_CRL_get0_by_cert`: first entry in serial-number order whose issuer
    /// matches.
    #[must_use]
    pub fn find_revoked(&self, serial: &[u8], issuer_canon: &[u8]) -> Option<&RevokedCert<'a>> {
        let crl_issuer = crate::display::name_canonical(&self.issuer).ok();
        self.revoked.iter().find(|r| {
            r.serial == serial
                && match &r.issuer {
                    None => crl_issuer.as_deref() == Some(issuer_canon),
                    Some(names) => names.iter().any(|g| match g {
                        GeneralName::Directory(n) => {
                            crate::display::name_canonical(n).is_ok_and(|c| c == issuer_canon)
                        }
                        _ => false,
                    }),
                }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Revoked serial numbers are strict DER INTEGERs: a non-minimal one
    /// (`02 02 00 01`) rejects the CRL.
    #[test]
    fn revoked_serial_minimal() {
        // v1 CRL, one revoked entry (serial 1), dummy signature.
        const CRL: [u8; 83] = [
            0x30, 0x51, 0x30, 0x3F, 0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04,
            0x03, 0x02, 0x30, 0x0C, 0x31, 0x0A, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C,
            0x01, 0x61, 0x17, 0x0D, 0x32, 0x35, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30,
            0x30, 0x30, 0x5A, 0x30, 0x14, 0x30, 0x12, 0x02, 0x01, 0x01, 0x17, 0x0D, 0x32, 0x35,
            0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5A, 0x30, 0x0A, 0x06,
            0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02, 0x03, 0x02, 0x00, 0x01,
        ];
        let c = CertificateList::parse(&CRL).unwrap();
        assert_eq!(c.revoked.first().map(|r| r.serial), Some(&[0x01][..]));
        let mut padded = CRL.to_vec();
        padded.splice(49..52, [0x02, 0x02, 0x00, 0x01]);
        for i in [1, 3, 46, 48] {
            if let Some(l) = padded.get_mut(i) {
                *l += 1;
            }
        }
        assert!(CertificateList::parse(&padded).is_err());
    }

    #[test]
    fn idp_and_reasons() {
        // SEQUENCE { [2] TRUE, [3] BIT STRING (keyCompromise) }
        let v = [0x30, 0x07, 0x82, 0x01, 0xFF, 0x83, 0x02, 0x06, 0x40];
        let idp = IssuingDistributionPoint::parse(&v).unwrap();
        assert!(idp.only_ca && !idp.only_user);
        assert_eq!(idp.only_some_reasons, Some(1 << 1));
        // Encoded FALSE boolean: rejected (DER).
        assert!(IssuingDistributionPoint::parse(&[0x30, 0x03, 0x81, 0x01, 0x00]).is_err());
    }
}
