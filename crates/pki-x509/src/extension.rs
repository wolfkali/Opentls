//! X.509 v3 extensions (RFC 5280 §4.2): generic parsing (type, `critical`,
//! value) and typed decoders for the standard extensions.
//!
//! | Extension | OID | Decoder |
//! |---|---|---|
//! | `basicConstraints` | 2.5.29.19 | [`BasicConstraints`] |
//! | `keyUsage` | 2.5.29.15 | [`KeyUsage`] |
//! | `extKeyUsage` | 2.5.29.37 | [`ext_key_usage`] |
//! | `subjectAltName` / `issuerAltName` | 2.5.29.17 / 18 | [`crate::general_name`] |
//! | `subjectKeyIdentifier` | 2.5.29.14 | [`subject_key_id`] |
//! | `authorityKeyIdentifier` | 2.5.29.35 | [`AuthorityKeyId`] |
//! | `cRLDistributionPoints` / `freshestCRL` | 2.5.29.31 / 46 | [`DistributionPoint`] |
//! | `authorityInfoAccess` / `subjectInfoAccess` | 1.3.6.1.5.5.7.1.1 / 11 | [`AccessDescription`] |
//! | `certificatePolicies` | 2.5.29.32 | [`PolicyInformation`] |
//! | `policyMappings` | 2.5.29.33 | [`policy_mappings`] |
//! | `policyConstraints` | 2.5.29.36 | [`PolicyConstraints`] |
//! | `inhibitAnyPolicy` | 2.5.29.54 | [`inhibit_any_policy`] |
//! | `nameConstraints` | 2.5.29.30 | [`NameConstraints`] |
//!
//! Absent `critical` means false; an explicitly encoded `FALSE` (not DER) is
//! tolerated as OpenSSL does. Rejecting an unsupported critical extension is
//! the job of path validation (RFC 5280 §6.1.4, step (o)), which relies on
//! [`is_supported`].
//!
//! Validation: module tests; `tests/cert_oracles.rs` (extensions set by
//! `openssl req -addext` re-read).

use formats_store::der::{BitString, Reader, Tag, Tlv};
use formats_store::oid::{ObjectIdentifier, Oid};

use crate::Error;
use crate::general_name::{GeneralName, names_in};
use crate::name::Name;

/// OIDs of extensions and usage identifiers.
pub mod oids {
    use formats_store::oid::Oid;

    /// `subjectKeyIdentifier`.
    pub const SUBJECT_KEY_ID: Oid = Oid::from_dotted("2.5.29.14");
    /// `keyUsage`.
    pub const KEY_USAGE: Oid = Oid::from_dotted("2.5.29.15");
    /// `subjectAltName`.
    pub const SUBJECT_ALT_NAME: Oid = Oid::from_dotted("2.5.29.17");
    /// `issuerAltName`.
    pub const ISSUER_ALT_NAME: Oid = Oid::from_dotted("2.5.29.18");
    /// `basicConstraints`.
    pub const BASIC_CONSTRAINTS: Oid = Oid::from_dotted("2.5.29.19");
    /// `nameConstraints`.
    pub const NAME_CONSTRAINTS: Oid = Oid::from_dotted("2.5.29.30");
    /// `cRLDistributionPoints`.
    pub const CRL_DISTRIBUTION_POINTS: Oid = Oid::from_dotted("2.5.29.31");
    /// `certificatePolicies`.
    pub const CERTIFICATE_POLICIES: Oid = Oid::from_dotted("2.5.29.32");
    /// `policyMappings`.
    pub const POLICY_MAPPINGS: Oid = Oid::from_dotted("2.5.29.33");
    /// `authorityKeyIdentifier`.
    pub const AUTHORITY_KEY_ID: Oid = Oid::from_dotted("2.5.29.35");
    /// `policyConstraints`.
    pub const POLICY_CONSTRAINTS: Oid = Oid::from_dotted("2.5.29.36");
    /// `extKeyUsage`.
    pub const EXT_KEY_USAGE: Oid = Oid::from_dotted("2.5.29.37");
    /// `freshestCRL`.
    pub const FRESHEST_CRL: Oid = Oid::from_dotted("2.5.29.46");
    /// `inhibitAnyPolicy`.
    pub const INHIBIT_ANY_POLICY: Oid = Oid::from_dotted("2.5.29.54");
    /// `authorityInfoAccess`.
    pub const AUTHORITY_INFO_ACCESS: Oid = Oid::from_dotted("1.3.6.1.5.5.7.1.1");
    /// `subjectInfoAccess`.
    pub const SUBJECT_INFO_ACCESS: Oid = Oid::from_dotted("1.3.6.1.5.5.7.1.11");
    /// `anyPolicy`.
    pub const ANY_POLICY: Oid = Oid::from_dotted("2.5.29.32.0");
    /// `anyExtendedKeyUsage`.
    pub const ANY_EKU: Oid = Oid::from_dotted("2.5.29.37.0");
    /// `id-kp-serverAuth`.
    pub const SERVER_AUTH: Oid = Oid::from_dotted("1.3.6.1.5.5.7.3.1");
    /// `id-kp-clientAuth`.
    pub const CLIENT_AUTH: Oid = Oid::from_dotted("1.3.6.1.5.5.7.3.2");
    /// `id-kp-codeSigning`.
    pub const CODE_SIGNING: Oid = Oid::from_dotted("1.3.6.1.5.5.7.3.3");
    /// `id-kp-emailProtection`.
    pub const EMAIL_PROTECTION: Oid = Oid::from_dotted("1.3.6.1.5.5.7.3.4");
    /// `id-kp-timeStamping`.
    pub const TIME_STAMPING: Oid = Oid::from_dotted("1.3.6.1.5.5.7.3.8");
    /// `id-kp-OCSPSigning`.
    pub const OCSP_SIGNING: Oid = Oid::from_dotted("1.3.6.1.5.5.7.3.9");
    /// `id-kp-documentSigning` (RFC 9336). OpenSSL 4.0 has neither a name nor
    /// an `X509_PURPOSE` for it: it is displayed in dotted form and refused
    /// by name in `-addext` (like OpenSSL); callers check it in
    /// [`super::ext_key_usage`]. Path validation does not treat it as
    /// satisfying any [`crate::verify::Purpose`] (`xku_reject`).
    pub const DOCUMENT_SIGNING: Oid = Oid::from_dotted("1.3.6.1.5.5.7.3.36");
}

/// Parsed extension.
#[derive(Clone, Copy, Debug)]
pub struct Extension<'a> {
    /// Type.
    pub oid: ObjectIdentifier<'a>,
    /// Critical.
    pub critical: bool,
    /// `critical` was encoded as an explicit `FALSE` (not DER, tolerated as
    /// OpenSSL does). Re-encoders that must reproduce the bytes read (the
    /// C ABI's `i2d_X509` after `d2i_X509`, where OpenSSL keeps the
    /// `ASN1_BOOLEAN` value 0 apart from the absent -1) keep it; new
    /// encodings omit it.
    pub explicit_false: bool,
    /// Value: content of the `extnValue` OCTET STRING (DER of the extension).
    pub value: &'a [u8],
}

impl<'a> Extension<'a> {
    /// Reads an `Extension`.
    ///
    /// # Errors
    ///
    /// Invalid DER.
    pub fn read(r: &mut Reader<'a>) -> Result<Self, Error> {
        let mut s = r.sequence()?;
        let oid = s.oid()?;
        let (critical, explicit_false) = match s.read_optional(Tag::BOOLEAN)? {
            Some(t) => match t.value {
                [0xFF] => (true, false),
                [0x00] => (false, true),
                _ => return Err(Error::InvalidExtension),
            },
            None => (false, false),
        };
        let value = s.octet_string()?;
        s.finish()?;
        Ok(Self {
            oid,
            critical,
            explicit_false,
            value,
        })
    }
}

/// Extensions whose processing is implemented (a critical extension missing
/// from this list must fail validation, RFC 5280 §4.2; list aligned with
/// OpenSSL's `X509_supported_extension` for standard extensions).
#[must_use]
pub fn is_supported(oid: ObjectIdentifier<'_>) -> bool {
    [
        oids::KEY_USAGE,
        oids::SUBJECT_ALT_NAME,
        oids::BASIC_CONSTRAINTS,
        oids::CERTIFICATE_POLICIES,
        oids::CRL_DISTRIBUTION_POINTS,
        oids::EXT_KEY_USAGE,
        oids::POLICY_CONSTRAINTS,
        oids::NAME_CONSTRAINTS,
        oids::POLICY_MAPPINGS,
        oids::INHIBIT_ANY_POLICY,
    ]
    .iter()
    .any(|o| oid == *o)
}

/// Reader over an extension value, which must contain exactly one element
/// with tag `tag`.
fn single<'a>(value: &'a [u8], tag: Tag) -> Result<(Reader<'a>, Tlv<'a>), Error> {
    let mut r = Reader::new(value);
    let t = r.read(tag).map_err(|_| Error::InvalidExtension)?;
    r.finish().map_err(|_| Error::InvalidExtension)?;
    Ok((r, t))
}

/// `basicConstraints`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct BasicConstraints {
    /// `cA`.
    pub ca: bool,
    /// `pathLenConstraint`.
    pub path_len: Option<u64>,
}

impl BasicConstraints {
    /// Decodes the extension value.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidExtension`].
    pub fn parse(value: &[u8]) -> Result<Self, Error> {
        let (r, t) = single(value, Tag::SEQUENCE)?;
        let mut s = r.enter(&t)?;
        let ca = match s.read_optional(Tag::BOOLEAN)? {
            Some(b) => b.value == [0xFF],
            None => false,
        };
        let path_len = if s.is_empty() { None } else { Some(s.u64()?) };
        s.finish().map_err(|_| Error::InvalidExtension)?;
        Ok(Self { ca, path_len })
    }
}

/// `keyUsage` (bits 0 to 8, RFC 5280 §4.2.1.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct KeyUsage(pub u16);

impl KeyUsage {
    /// `digitalSignature`.
    pub const DIGITAL_SIGNATURE: u16 = 1 << 0;
    /// `nonRepudiation` / `contentCommitment`.
    pub const NON_REPUDIATION: u16 = 1 << 1;
    /// `keyEncipherment`.
    pub const KEY_ENCIPHERMENT: u16 = 1 << 2;
    /// `dataEncipherment`.
    pub const DATA_ENCIPHERMENT: u16 = 1 << 3;
    /// `keyAgreement`.
    pub const KEY_AGREEMENT: u16 = 1 << 4;
    /// `keyCertSign`.
    pub const KEY_CERT_SIGN: u16 = 1 << 5;
    /// `cRLSign`.
    pub const CRL_SIGN: u16 = 1 << 6;
    /// `encipherOnly`.
    pub const ENCIPHER_ONLY: u16 = 1 << 7;
    /// `decipherOnly`.
    pub const DECIPHER_ONLY: u16 = 1 << 8;

    /// Decodes the extension value (BIT STRING).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidExtension`].
    pub fn parse(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let b: BitString<'_> = r.bit_string().map_err(|_| Error::InvalidExtension)?;
        r.finish().map_err(|_| Error::InvalidExtension)?;
        let mut v = 0u16;
        for i in 0..9 {
            if b.bit(i) {
                v |= 1 << i;
            }
        }
        Ok(Self(v))
    }

    /// True if all bits of `mask` are set.
    #[must_use]
    pub const fn has(self, mask: u16) -> bool {
        self.0 & mask == mask
    }
}

/// `extKeyUsage`: usage identifiers.
///
/// # Errors
///
/// [`Error::InvalidExtension`] (empty list, invalid OID).
pub fn ext_key_usage(value: &[u8]) -> Result<Vec<ObjectIdentifier<'_>>, Error> {
    let (r, t) = single(value, Tag::SEQUENCE)?;
    let mut s = r.enter(&t)?;
    let mut out = Vec::new();
    while !s.is_empty() {
        out.push(s.oid()?);
    }
    if out.is_empty() {
        return Err(Error::InvalidExtension);
    }
    Ok(out)
}

/// `subjectKeyIdentifier`: identifier.
///
/// # Errors
///
/// [`Error::InvalidExtension`].
pub fn subject_key_id(value: &[u8]) -> Result<&[u8], Error> {
    single(value, Tag::OCTET_STRING).map(|(_, t)| t.value)
}

/// `authorityKeyIdentifier`.
#[derive(Clone, Debug, Default)]
pub struct AuthorityKeyId<'a> {
    /// `keyIdentifier`.
    pub key_id: Option<&'a [u8]>,
    /// `authorityCertIssuer`.
    pub issuer: Option<Vec<GeneralName<'a>>>,
    /// `authorityCertSerialNumber` (INTEGER content).
    pub serial: Option<&'a [u8]>,
}

impl<'a> AuthorityKeyId<'a> {
    /// Decodes the extension value.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidExtension`]; invalid names.
    pub fn parse(value: &'a [u8]) -> Result<Self, Error> {
        let (r, t) = single(value, Tag::SEQUENCE)?;
        let mut s = r.enter(&t)?;
        let key_id = s.read_optional(Tag::context(0, false))?.map(|t| t.value);
        let issuer = match s.read_optional(Tag::context(1, true))? {
            Some(t) => Some(names_in(&s, &t)?),
            None => None,
        };
        let serial = s.read_optional(Tag::context(2, false))?.map(|t| t.value);
        s.finish().map_err(|_| Error::InvalidExtension)?;
        // RFC 5280 §4.2.1.1: issuer and serial number go together.
        if issuer.is_some() != serial.is_some() {
            return Err(Error::InvalidExtension);
        }
        Ok(Self {
            key_id,
            issuer,
            serial,
        })
    }
}

/// Name of a distribution point.
#[derive(Clone, Debug)]
pub enum DistributionPointName<'a> {
    /// `fullName [0]`.
    Full(Vec<GeneralName<'a>>),
    /// `nameRelativeToCRLIssuer [1]` (RDN, raw DER).
    RelativeToIssuer(&'a [u8]),
}

/// `DistributionPoint` (`cRLDistributionPoints`, `freshestCRL`).
#[derive(Clone, Debug, Default)]
pub struct DistributionPoint<'a> {
    /// `distributionPoint [0]`.
    pub name: Option<DistributionPointName<'a>>,
    /// `reasons [1]` (bits `ReasonFlags`).
    pub reasons: Option<u16>,
    /// `cRLIssuer [2]`.
    pub crl_issuer: Option<Vec<GeneralName<'a>>>,
}

impl<'a> DistributionPoint<'a> {
    /// Decodes `CRLDistributionPoints` / `FreshestCRL`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidExtension`]; invalid names.
    pub fn parse_list(value: &'a [u8]) -> Result<Vec<Self>, Error> {
        let (r, t) = single(value, Tag::SEQUENCE)?;
        let mut list = r.enter(&t)?;
        let mut out = Vec::new();
        while !list.is_empty() {
            let mut dp = list.sequence()?;
            let mut p = Self::default();
            if let Some(mut n) = dp.explicit(0)? {
                let c = n.read_tlv()?;
                p.name = Some(match c.tag.0 {
                    0xA0 => DistributionPointName::Full(names_in(&n, &c)?),
                    0xA1 => DistributionPointName::RelativeToIssuer(c.value),
                    _ => return Err(Error::InvalidExtension),
                });
                n.finish()?;
            }
            if let Some(b) = dp.read_optional(Tag::context(1, false))? {
                let bits = b.as_bit_string().map_err(|_| Error::InvalidExtension)?;
                p.reasons = Some(
                    (0..9)
                        .filter(|&i| bits.bit(i))
                        .fold(0u16, |a, i| a | 1 << i),
                );
            }
            if let Some(t) = dp.read_optional(Tag::context(2, true))? {
                p.crl_issuer = Some(names_in(&dp, &t)?);
            }
            dp.finish().map_err(|_| Error::InvalidExtension)?;
            // RFC 5280 §4.2.1.13: at least the name or the issuer.
            if p.name.is_none() && p.crl_issuer.is_none() {
                return Err(Error::InvalidExtension);
            }
            out.push(p);
        }
        if out.is_empty() {
            return Err(Error::InvalidExtension);
        }
        Ok(out)
    }
}

/// `AccessDescription` (`authorityInfoAccess`, `subjectInfoAccess`).
#[derive(Clone, Debug)]
pub struct AccessDescription<'a> {
    /// `accessMethod` (`id-ad-ocsp`, `id-ad-caIssuers`…).
    pub method: ObjectIdentifier<'a>,
    /// `accessLocation`.
    pub location: GeneralName<'a>,
}

impl<'a> AccessDescription<'a> {
    /// Decodes an access list.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidExtension`]; invalid names.
    pub fn parse_list(value: &'a [u8]) -> Result<Vec<Self>, Error> {
        let (r, t) = single(value, Tag::SEQUENCE)?;
        let mut list = r.enter(&t)?;
        let mut out = Vec::new();
        while !list.is_empty() {
            let mut a = list.sequence()?;
            let method = a.oid()?;
            let location = GeneralName::read(&mut a)?;
            a.finish().map_err(|_| Error::InvalidExtension)?;
            out.push(Self { method, location });
        }
        if out.is_empty() {
            return Err(Error::InvalidExtension);
        }
        Ok(out)
    }
}

/// `PolicyInformation` (`certificatePolicies`).
#[derive(Clone, Debug)]
pub struct PolicyInformation<'a> {
    /// Policy identifier.
    pub policy: ObjectIdentifier<'a>,
    /// Qualifiers: type and value (raw DER).
    pub qualifiers: Vec<(ObjectIdentifier<'a>, Tlv<'a>)>,
}

impl<'a> PolicyInformation<'a> {
    /// Decodes `certificatePolicies`; a duplicate policy is rejected (RFC 5280
    /// §4.2.1.4).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidExtension`].
    pub fn parse_list(value: &'a [u8]) -> Result<Vec<Self>, Error> {
        let (r, t) = single(value, Tag::SEQUENCE)?;
        let mut list = r.enter(&t)?;
        let mut out: Vec<Self> = Vec::new();
        while !list.is_empty() {
            let mut p = list.sequence()?;
            let policy = p.oid()?;
            let mut qualifiers = Vec::new();
            if let Some(qt) = p.read_optional(Tag::SEQUENCE)? {
                let mut qs = p.enter(&qt)?;
                while !qs.is_empty() {
                    let mut q = qs.sequence()?;
                    let id = q.oid()?;
                    let v = q.read_tlv()?;
                    q.finish().map_err(|_| Error::InvalidExtension)?;
                    qualifiers.push((id, v));
                }
            }
            p.finish().map_err(|_| Error::InvalidExtension)?;
            if out.iter().any(|x| x.policy == policy) {
                return Err(Error::InvalidExtension);
            }
            out.push(Self { policy, qualifiers });
        }
        if out.is_empty() {
            return Err(Error::InvalidExtension);
        }
        Ok(out)
    }
}

/// `policyMappings`: pairs (`issuerDomainPolicy`, `subjectDomainPolicy`).
///
/// # Errors
///
/// [`Error::InvalidExtension`].
pub fn policy_mappings(
    value: &[u8],
) -> Result<Vec<(ObjectIdentifier<'_>, ObjectIdentifier<'_>)>, Error> {
    let (r, t) = single(value, Tag::SEQUENCE)?;
    let mut list = r.enter(&t)?;
    let mut out = Vec::new();
    while !list.is_empty() {
        let mut m = list.sequence()?;
        let a = m.oid()?;
        let b = m.oid()?;
        m.finish().map_err(|_| Error::InvalidExtension)?;
        out.push((a, b));
    }
    if out.is_empty() {
        return Err(Error::InvalidExtension);
    }
    Ok(out)
}

/// `policyConstraints`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct PolicyConstraints {
    /// `requireExplicitPolicy [0]`.
    pub require_explicit: Option<u64>,
    /// `inhibitPolicyMapping [1]`.
    pub inhibit_mapping: Option<u64>,
}

impl PolicyConstraints {
    /// Decodes the value; an empty extension is rejected (RFC 5280
    /// §4.2.1.11).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidExtension`].
    pub fn parse(value: &[u8]) -> Result<Self, Error> {
        let (r, t) = single(value, Tag::SEQUENCE)?;
        let mut s = r.enter(&t)?;
        let int = |t: Option<Tlv<'_>>| -> Result<Option<u64>, Error> {
            t.map(|t| t.as_integer().and_then(|i| i.to_u64()).map_err(Error::from))
                .transpose()
        };
        let require_explicit = int(s.read_optional(Tag::context(0, false))?)?;
        let inhibit_mapping = int(s.read_optional(Tag::context(1, false))?)?;
        s.finish().map_err(|_| Error::InvalidExtension)?;
        if require_explicit.is_none() && inhibit_mapping.is_none() {
            return Err(Error::InvalidExtension);
        }
        Ok(Self {
            require_explicit,
            inhibit_mapping,
        })
    }
}

/// `inhibitAnyPolicy`: `SkipCerts`.
///
/// # Errors
///
/// [`Error::InvalidExtension`].
pub fn inhibit_any_policy(value: &[u8]) -> Result<u64, Error> {
    let mut r = Reader::new(value);
    let v = r.u64().map_err(|_| Error::InvalidExtension)?;
    r.finish().map_err(|_| Error::InvalidExtension)?;
    Ok(v)
}

/// `GeneralSubtree` (`nameConstraints`).
#[derive(Clone, Debug)]
pub struct GeneralSubtree<'a> {
    /// Base.
    pub base: GeneralName<'a>,
    /// `minimum` (0; RFC 5280 requires 0).
    pub minimum: u64,
    /// `maximum` (absent; forbidden by RFC 5280).
    pub maximum: Option<u64>,
}

/// `nameConstraints`.
#[derive(Clone, Debug, Default)]
pub struct NameConstraints<'a> {
    /// `permittedSubtrees [0]`.
    pub permitted: Vec<GeneralSubtree<'a>>,
    /// `excludedSubtrees [1]`.
    pub excluded: Vec<GeneralSubtree<'a>>,
}

impl<'a> NameConstraints<'a> {
    /// Decodes the value; `minimum` ≠ 0 or `maximum` present rejected (RFC 5280
    /// §4.2.1.10, like OpenSSL); empty extension rejected.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidExtension`]; invalid names.
    pub fn parse(value: &'a [u8]) -> Result<Self, Error> {
        let (r, t) = single(value, Tag::SEQUENCE)?;
        let mut s = r.enter(&t)?;
        let mut nc = Self::default();
        for (tag, out) in [
            (Tag::context(0, true), &mut nc.permitted),
            (Tag::context(1, true), &mut nc.excluded),
        ] {
            if let Some(t) = s.read_optional(tag)? {
                let mut subs = s.enter(&t)?;
                while !subs.is_empty() {
                    let mut st = subs.sequence()?;
                    let base = GeneralName::read(&mut st)?;
                    let minimum = match st.read_optional(Tag::context(0, false))? {
                        Some(m) => m.as_integer()?.to_u64()?,
                        None => 0,
                    };
                    let maximum = match st.read_optional(Tag::context(1, false))? {
                        Some(m) => Some(m.as_integer()?.to_u64()?),
                        None => None,
                    };
                    st.finish().map_err(|_| Error::InvalidExtension)?;
                    if minimum != 0 || maximum.is_some() {
                        return Err(Error::InvalidExtension);
                    }
                    out.push(GeneralSubtree {
                        base,
                        minimum,
                        maximum,
                    });
                }
                if out.is_empty() {
                    return Err(Error::InvalidExtension);
                }
            }
        }
        s.finish().map_err(|_| Error::InvalidExtension)?;
        if nc.permitted.is_empty() && nc.excluded.is_empty() {
            return Err(Error::InvalidExtension);
        }
        Ok(nc)
    }
}

/// `directoryName` of a list, if any (helper for the AKI).
#[must_use]
pub fn first_directory_name<'n, 'a>(names: &'n [GeneralName<'a>]) -> Option<&'n Name<'a>> {
    names.iter().find_map(|n| match n {
        GeneralName::Directory(d) => Some(d),
        _ => None,
    })
}

/// True if `oid` is OID `o`.
#[must_use]
pub fn is(oid: ObjectIdentifier<'_>, o: Oid) -> bool {
    oid == o
}

/// `TLS feature` extension (RFC 7633, `1.3.6.1.5.5.7.1.24`): `SEQUENCE OF
/// INTEGER`, returned as the INTEGER contents (`5` = `status_request`,
/// "must staple").
///
/// # Errors
///
/// [`Error::InvalidExtension`].
pub fn tls_features(value: &[u8]) -> Result<Vec<&[u8]>, Error> {
    let (r, t) = single(value, Tag::SEQUENCE)?;
    let mut s = r.enter(&t)?;
    let mut out = Vec::new();
    while !s.is_empty() {
        out.push(
            s.read(Tag::INTEGER)
                .map_err(|_| Error::InvalidExtension)?
                .value,
        );
    }
    Ok(out)
}

/// `DisplayText` (RFC 5280 §4.2.1.4: `IA5String`, `VisibleString`,
/// `BMPString` or `UTF8String`) at the start of `der`: (universal tag,
/// content, encoded length).
///
/// # Errors
///
/// [`Error::InvalidExtension`] (other type, invalid DER).
pub fn display_text(der: &[u8]) -> Result<(u8, &[u8], usize), Error> {
    let mut r = Reader::new(der);
    let t = r.read_tlv().map_err(|_| Error::InvalidExtension)?;
    if !matches!(t.tag.0, 0x16 | 0x1A | 0x1E | 0x0C) {
        return Err(Error::InvalidExtension);
    }
    Ok((t.tag.0, t.value, t.raw.len()))
}

/// OID of the TLS feature extension.
pub const TLS_FEATURE: Oid = Oid::from_dotted("1.3.6.1.5.5.7.1.24");

#[cfg(test)]
mod tests {
    use super::*;

    /// The three encodings of `critical`: absent, explicit `TRUE`, explicit
    /// `FALSE` (tolerated, reported for faithful re-encoding).
    #[test]
    fn critical_encodings() {
        // SEQUENCE { OID basicConstraints, [BOOLEAN], OCTET STRING { 30 00 } }
        let read = |crit: &[u8]| {
            let mut der = vec![0x30, u8::try_from(9 + crit.len()).unwrap()];
            der.extend_from_slice(&[0x06, 0x03, 0x55, 0x1D, 0x13]);
            der.extend_from_slice(crit);
            der.extend_from_slice(&[0x04, 0x02, 0x30, 0x00]);
            let mut r = Reader::new(&der);
            let e = Extension::read(&mut r).unwrap();
            (e.critical, e.explicit_false)
        };
        assert_eq!(read(&[]), (false, false));
        assert_eq!(read(&[0x01, 0x01, 0xFF]), (true, false));
        assert_eq!(read(&[0x01, 0x01, 0x00]), (false, true));
    }

    /// RFC 9336 `id-kp-documentSigning` is read like any other usage.
    #[test]
    fn document_signing_eku() {
        // SEQUENCE { OID 1.3.6.1.5.5.7.3.36 }
        let v = [
            0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x24,
        ];
        let ekus = ext_key_usage(&v).unwrap();
        assert_eq!(ekus.len(), 1);
        assert!(ekus.first().is_some_and(|o| *o == oids::DOCUMENT_SIGNING));
    }

    #[test]
    fn basic_and_key_usage() {
        // SEQUENCE { BOOLEAN TRUE, INTEGER 0 }
        let bc =
            BasicConstraints::parse(&[0x30, 0x06, 0x01, 0x01, 0xFF, 0x02, 0x01, 0x00]).unwrap();
        assert_eq!(
            bc,
            BasicConstraints {
                ca: true,
                path_len: Some(0)
            }
        );
        assert_eq!(
            BasicConstraints::parse(&[0x30, 0x00]).unwrap(),
            BasicConstraints::default()
        );
        // BIT STRING: digitalSignature + keyCertSign (bits 0, 5) → 0x84, 2 unused bits.
        let ku = KeyUsage::parse(&[0x03, 0x02, 0x02, 0x84]).unwrap();
        assert!(ku.has(KeyUsage::DIGITAL_SIGNATURE | KeyUsage::KEY_CERT_SIGN));
        assert!(!ku.has(KeyUsage::CRL_SIGN));
        // Trailing data.
        assert!(BasicConstraints::parse(&[0x30, 0x00, 0x00]).is_err());
    }

    #[test]
    fn tls_features_and_display_text() {
        let v = [0x30, 0x03, 0x02, 0x01, 0x05];
        assert_eq!(super::tls_features(&v).unwrap(), vec![&[5u8][..]]);
        assert!(super::tls_features(&[0x30, 0x03, 0x04, 0x01, 0x05]).is_err());
        let d = [0x16, 0x02, b'h', b'i', 0xFF];
        assert_eq!(super::display_text(&d).unwrap(), (0x16, &b"hi"[..], 4));
        assert!(super::display_text(&[0x04, 0x00]).is_err());
    }
}
