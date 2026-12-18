//! Certificate issuance: building the `TBSCertificate`, adding extensions
//! described by text values (`-addext` form), signing (`X509_sign`,
//! `openssl req -x509`, `openssl x509 -req -CA`). Configuration files and
//! sections are retired with the `conf` module (`docs/specs/decisions.md`
//! §1.12).
//!
//! ## Contract (OpenSSL 4.0, `apps/x509.c`, `apps/req.c`,
//! `apps/lib/apps.c`, documented port)
//!
//! - Version v3 (`do_X509_sign`), unless v1 is explicitly requested
//!   ([`CertBuilder::force_v1`], `-x509v1`: only without extensions; kept
//!   for compatibility, a v1 certificate can only be a self-signed anchor or
//!   a leaf in path validation).
//! - Serial number: positive and non-zero (RFC 5280 §4.1.2.2); zero or
//!   negative values are refused ([`Error::InvalidSerialNumber`]) where
//!   OpenSSL emits them (`-set_serial 0`, `-set_serial -5`). Reading and path
//!   validation still accept them (see [`crate::certificate`]).
//! - Dates encoded per RFC 5280 (`UTCTime` up to 2049, `GeneralizedTime`
//!   after).
//! - Extensions of a list added in order (SKI before AKI if written after
//!   it), each **replacing** an extension with the same OID
//!   (`X509V3_CTX_REPLACE`); `subjectKeyIdentifier = none` and
//!   `authorityKeyIdentifier = none` remove the extension.
//! - Context: for a self-issued certificate, the issuer is the certificate
//!   being built (its already-added SKI feeds the AKI); the issuer key, if
//!   given, decides whether the certificate is self-signed.
//! - OpenSSL's default signature algorithm for the key.
//! - The subject SPKI must decode into an allowed key
//!   ([`formats_store::key::PublicKey::from_der`]): malformed SPKIs and
//!   refused keys (RSA < 2048 bits, removed curves) fail issuance, where
//!   OpenSSL certifies them.
//!
//! Extensions requested in a CSR are **never copied raw**:
//! [`CertBuilder::apply_requested_extensions`] only takes those explicitly
//! allowed by a [`RequestedExtensionPolicy`] (§1.13).
//!
//! The produced certificate is re-read by [`X509::from_der`]: an unreadable
//! extension (non-ASCII IA5String…) fails the issuance.
//!
//! Validation: `tests/issue_oracles.rs` (bytes identical to OpenSSL for
//! deterministic signatures).

use formats_store::der::{self, BitStringOctets, Constructed, Raw, Tag, Time};
use formats_store::key::PrivateKey;
use formats_store::signature::SignatureAlgorithm;

use crate::extension::{self, BasicConstraints, Extension, KeyUsage, oids};
use crate::general_name::GeneralName;
use crate::ocsp::OwnedExtension;
use crate::v3conf::{self, IssuerView, V3Context};
use crate::{Error, X509};

/// Issuer of a certificate being built.
#[derive(Clone, Copy, Debug)]
pub enum Issuer<'a> {
    /// Self-issued certificate: issuer = subject, signed by the key whose public
    /// part is given (`X509V3_set_issuer_pkey`).
    SelfIssued {
        /// SPKI DER of the issuer key.
        issuer_spki: &'a [u8],
    },
    /// Existing CA certificate.
    Ca(&'a X509),
}

/// Certificate being built.
#[derive(Clone, Debug)]
pub struct CertBuilder {
    /// Serial number (INTEGER content, minimal two's complement): must be
    /// positive and non-zero ([`Error::InvalidSerialNumber`] otherwise).
    pub serial: Vec<u8>,
    /// Issuer name (DER).
    pub issuer: Vec<u8>,
    /// Subject name (DER).
    pub subject: Vec<u8>,
    /// Start of validity.
    pub not_before: Time,
    /// End of validity.
    pub not_after: Time,
    /// Subject SPKI (DER): must decode into a key allowed by the key policy
    /// (checked by [`CertBuilder::sign`]).
    pub spki: Vec<u8>,
    /// Extensions, in order.
    pub extensions: Vec<OwnedExtension>,
    /// Force version v1 (`-x509v1`): forbidden with extensions
    /// ([`Error::InvalidVersion`]).
    pub force_v1: bool,
}

/// Policy for copying extensions requested in a CSR
/// (`docs/specs/decisions.md` §1.13). **Nothing is copied by default**:
/// [`RequestedExtensionPolicy::default`] has an empty allowlist.
///
/// Controlled equivalent of OpenSSL's `copy_extensions = copy`; there is no
/// equivalent of `copyall` (raw copy).
#[derive(Clone, Debug, Default)]
pub struct RequestedExtensionPolicy {
    /// Extension types the CA agrees to copy (allowlist). CA-reserved extensions
    /// ([`CA_RESERVED`]) stay refused even if listed.
    pub allowed: Vec<formats_store::oid::Oid>,
    /// Accept `basicConstraints` with `cA = TRUE` (false by default: a CSR
    /// cannot obtain a CA certificate on its own).
    pub allow_ca: bool,
    /// Allowed `keyUsage` bits; a requested bit outside the mask drops the
    /// extension. `0` (default): no bit, so `keyUsage` is dropped.
    pub key_usage_mask: u16,
    /// Check of each `subjectAltName` name (e.g. domain validated by the CA);
    /// `None`: no extra check.
    pub name_check: Option<fn(&GeneralName<'_>) -> bool>,
    /// Refuse issuance ([`Error::RequestedExtensionRefused`]) as soon as a
    /// requested extension is dropped, instead of ignoring it (fail-closed).
    pub reject_on_refusal: bool,
}

/// Extensions only the CA sets, never copied from a CSR: key identifiers
/// (computed by the CA), name and policy constraints.
pub const CA_RESERVED: [formats_store::oid::Oid; 6] = [
    oids::SUBJECT_KEY_ID,
    oids::AUTHORITY_KEY_ID,
    oids::NAME_CONSTRAINTS,
    oids::POLICY_CONSTRAINTS,
    oids::POLICY_MAPPINGS,
    oids::INHIBIT_ANY_POLICY,
];

/// Reason a requested extension was dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefusalReason {
    /// Type not in the allowlist.
    NotAllowed,
    /// CA-reserved extension ([`CA_RESERVED`]).
    ReservedToCa,
    /// Extension already set by the CA (its value wins).
    AlreadySet,
    /// Value malformed for its type.
    Invalid,
    /// `basicConstraints` with `cA = TRUE` without `allow_ca`.
    CaNotAllowed,
    /// `keyUsage` bit outside `key_usage_mask`.
    KeyUsageNotAllowed,
    /// `subjectAltName` name refused by `name_check`.
    NameRefused,
}

/// Copy report: copied and dropped extensions (OID as DER content), for
/// logging and CA review.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RequestedExtensionsReport {
    /// Copied extensions, in CSR order.
    pub applied: Vec<Vec<u8>>,
    /// Dropped extensions and their reason.
    pub refused: Vec<(Vec<u8>, RefusalReason)>,
}

/// Reason for dropping `e` under `policy`, or `None` if it is copied.
fn refusal(
    e: &Extension<'_>,
    policy: &RequestedExtensionPolicy,
    already: &[OwnedExtension],
) -> Option<RefusalReason> {
    if CA_RESERVED.iter().any(|o| e.oid == *o) {
        return Some(RefusalReason::ReservedToCa);
    }
    if !policy.allowed.iter().any(|o| e.oid == *o) {
        return Some(RefusalReason::NotAllowed);
    }
    if already.iter().any(|x| x.oid == e.oid.as_bytes()) {
        return Some(RefusalReason::AlreadySet);
    }
    if extension::is(e.oid, oids::BASIC_CONSTRAINTS) {
        let Ok(bc) = BasicConstraints::parse(e.value) else {
            return Some(RefusalReason::Invalid);
        };
        if bc.ca && !policy.allow_ca {
            return Some(RefusalReason::CaNotAllowed);
        }
    } else if extension::is(e.oid, oids::KEY_USAGE) {
        let Ok(ku) = KeyUsage::parse(e.value) else {
            return Some(RefusalReason::Invalid);
        };
        if ku.0 & !policy.key_usage_mask != 0 || ku.0 == 0 {
            return Some(RefusalReason::KeyUsageNotAllowed);
        }
    } else if extension::is(e.oid, oids::EXT_KEY_USAGE) {
        if extension::ext_key_usage(e.value).is_err() {
            return Some(RefusalReason::Invalid);
        }
    } else if extension::is(e.oid, oids::SUBJECT_ALT_NAME) {
        let Ok(names) = crate::general_name::parse_general_names(e.value) else {
            return Some(RefusalReason::Invalid);
        };
        if names.is_empty() {
            return Some(RefusalReason::Invalid);
        }
        if let Some(check) = policy.name_check
            && !names.iter().all(check)
        {
            return Some(RefusalReason::NameRefused);
        }
    } else {
        // Other allowed type: a single DER element, no trailing byte.
        let mut r = formats_store::der::Reader::new(e.value);
        if r.read_tlv().is_err() || !r.is_empty() {
            return Some(RefusalReason::Invalid);
        }
    }
    None
}

/// True if `serial` (INTEGER content) is a positive, non-zero integer.
pub(crate) fn serial_is_positive(serial: &[u8]) -> bool {
    match serial.first() {
        None => false,
        Some(&b) if b & 0x80 != 0 => false,
        Some(_) => serial.iter().any(|&b| b != 0),
    }
}

impl CertBuilder {
    /// **Explicit, filtered copy** of the extensions requested in a CSR
    /// (`docs/specs/decisions.md` §1.13): only extensions in `policy`'s
    /// allowlist, not CA-reserved, not already set by the CA and whose value
    /// passes the checks for its type are added, as is (criticality included).
    /// The others are dropped and listed in the report. Call **after** the
    /// CA-set extensions, which take precedence.
    ///
    /// # Errors
    ///
    /// [`Error::RequestedExtensionRefused`] if an extension is dropped and
    /// `policy.reject_on_refusal` is true (nothing is added then).
    pub fn apply_requested_extensions(
        &mut self,
        requested: &[Extension<'_>],
        policy: &RequestedExtensionPolicy,
    ) -> Result<RequestedExtensionsReport, Error> {
        let mut report = RequestedExtensionsReport::default();
        let mut accepted = Vec::new();
        for e in requested {
            match refusal(e, policy, &self.extensions) {
                Some(reason) => report.refused.push((e.oid.as_bytes().to_vec(), reason)),
                None => {
                    report.applied.push(e.oid.as_bytes().to_vec());
                    accepted.push(OwnedExtension {
                        oid: e.oid.as_bytes().to_vec(),
                        critical: e.critical,
                        value: e.value.to_vec(),
                    });
                }
            }
        }
        if policy.reject_on_refusal && !report.refused.is_empty() {
            return Err(Error::RequestedExtensionRefused);
        }
        self.extensions.extend(accepted);
        Ok(report)
    }

    /// Extension context for issuer `issuer`.
    fn context(&self, issuer: Issuer<'_>) -> Result<V3Context, Error> {
        let (view, same, pkey) = match issuer {
            Issuer::SelfIssued { issuer_spki } => {
                let skid_ext = self
                    .extensions
                    .iter()
                    .find(|e| v3conf::is_skid(&e.oid))
                    .map(|e| e.value.clone());
                let san_ext = self
                    .extensions
                    .iter()
                    .find(|e| e.oid == oids::SUBJECT_ALT_NAME.as_bytes())
                    .map(|e| e.value.clone());
                (
                    IssuerView {
                        issuer_name: self.issuer.clone(),
                        serial: self.serial.clone(),
                        skid_ext,
                        san_ext,
                    },
                    true,
                    Some(issuer_spki.to_vec()),
                )
            }
            Issuer::Ca(x) => {
                let c = x.cert()?;
                let ext = |o: formats_store::oid::Oid| c.extension(o).map(|e| e.value.to_vec());
                (
                    IssuerView {
                        issuer_name: c.issuer.raw.to_vec(),
                        serial: c.serial.to_vec(),
                        skid_ext: ext(oids::SUBJECT_KEY_ID),
                        san_ext: ext(oids::SUBJECT_ALT_NAME),
                    },
                    false,
                    None,
                )
            }
        };
        Ok(V3Context {
            issuer: Some(view),
            subject_name: Some(self.subject.clone()),
            subject_spki: Some(self.spki.clone()),
            same_issuer: same,
            issuer_pkey_spki: pkey,
            test: false,
        })
    }

    /// Adds (or replaces) an extension; `None` removes the extension with the
    /// same name.
    fn put(&mut self, name: &str, ext: Option<OwnedExtension>) {
        match ext {
            Some(e) => {
                self.extensions.retain(|x| x.oid != e.oid);
                self.extensions.push(e);
            }
            None => {
                if let Ok(o) = formats_store::oid::from_openssl_name(name) {
                    self.extensions.retain(|x| x.oid != o);
                }
            }
        }
    }

    /// Adds the extension `name = value` (`-addext`).
    ///
    /// # Errors
    ///
    /// As [`v3conf::build_extension`].
    pub fn add_extension(
        &mut self,
        name: &str,
        value: &str,
        issuer: Issuer<'_>,
    ) -> Result<(), Error> {
        let ctx = self.context(issuer)?;
        let e = v3conf::build_extension(name, value, &ctx)?;
        self.put(name, e);
        Ok(())
    }

    /// Adds a list of `(name, value)` extensions in `X509V3_EXT_add_nconf`
    /// order (SKI before AKI).
    ///
    /// # Errors
    ///
    /// As [`v3conf::build_extension`].
    pub fn add_extensions(
        &mut self,
        entries: &[(String, String)],
        issuer: Issuer<'_>,
    ) -> Result<(), Error> {
        for i in v3conf::processing_order(entries) {
            let Some((name, value)) = entries.get(i) else {
                continue;
            };
            self.add_extension(name, value, issuer)?;
        }
        Ok(())
    }

    /// `TBSCertificate` DER for algorithm `alg_der`.
    fn tbs(&self, alg_der: &[u8]) -> Result<Vec<u8>, Error> {
        if self.force_v1 && !self.extensions.is_empty() {
            return Err(Error::InvalidVersion);
        }
        if !serial_is_positive(&self.serial) {
            return Err(Error::InvalidSerialNumber);
        }
        let mut body = Vec::new();
        if !self.force_v1 {
            body.extend_from_slice(&crate::encode_tlv(
                Tag::context(0, true),
                &[0x02, 0x01, 0x02],
            )?);
        }
        body.extend_from_slice(&crate::encode_tlv(Tag::INTEGER, &self.serial)?);
        body.extend_from_slice(alg_der);
        body.extend_from_slice(&self.issuer);
        let validity = [
            der::to_vec(&self.not_before.encode_rfc5280())?,
            der::to_vec(&self.not_after.encode_rfc5280())?,
        ]
        .concat();
        body.extend_from_slice(&crate::encode_tlv(Tag::SEQUENCE, &validity)?);
        body.extend_from_slice(&self.subject);
        body.extend_from_slice(&self.spki);
        if !self.extensions.is_empty() {
            let borrowed: Vec<crate::extension::Extension<'_>> = self
                .extensions
                .iter()
                .map(|e| {
                    Ok(crate::extension::Extension {
                        oid: formats_store::oid::ObjectIdentifier::from_content(&e.oid)
                            .map_err(|_| Error::InvalidExtension)?,
                        critical: e.critical,
                        explicit_false: false,
                        value: &e.value,
                    })
                })
                .collect::<Result<_, Error>>()?;
            let seq = crate::csr::encode_extensions(&borrowed)?;
            body.extend_from_slice(&crate::encode_tlv(Tag::context(3, true), &seq)?);
        }
        crate::encode_tlv(Tag::SEQUENCE, &body)
    }

    /// Signs the certificate with `key` (`alg`: OpenSSL's default for the key if
    /// absent).
    ///
    /// # Errors
    ///
    /// Key cannot sign; `Prohibited` (SHA-1, subject key refused by the key
    /// policy); invalid subject SPKI; version v1 with extensions;
    /// [`Error::InvalidSerialNumber`] (zero or negative serial); produced
    /// certificate unreadable.
    pub fn sign(&self, key: &PrivateKey, alg: Option<&SignatureAlgorithm>) -> Result<X509, Error> {
        let alg = match alg {
            Some(a) => *a,
            None => SignatureAlgorithm::default_for(&key.public_key())?,
        };
        // The subject key must be a well-formed key of a retained family and
        // size (RSA ≥ 2048 bits, retained curves: §1.9, §1.12): OpenTLS never
        // certifies a key path validation would refuse.
        formats_store::key::PublicKey::from_der(&self.spki)?;
        let alg_der = alg.to_der()?;
        let tbs = self.tbs(&alg_der)?;
        let sig = key.sign(&alg, &tbs)?;
        let cert = der::to_vec(&Constructed {
            tag: Tag::SEQUENCE,
            items: &[&Raw(&tbs), &Raw(&alg_der), &BitStringOctets(&sig)],
        })?;
        X509::from_der(cert)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use formats_store::oid::Oid;

    /// Minimal builder (only extensions matter here).
    fn builder() -> CertBuilder {
        CertBuilder {
            serial: vec![1],
            issuer: Vec::new(),
            subject: Vec::new(),
            not_before: Time::from_unix(0).unwrap(),
            not_after: Time::from_unix(0).unwrap(),
            spki: Vec::new(),
            extensions: Vec::new(),
            force_v1: false,
        }
    }

    fn ext<'a>(oid: &'a Oid, critical: bool, value: &'a [u8]) -> Extension<'a> {
        Extension {
            oid: oid.as_oid(),
            critical,
            explicit_false: false,
            value,
        }
    }

    const BC_CA: [u8; 5] = [0x30, 0x03, 0x01, 0x01, 0xFF];
    const BC_LEAF: [u8; 2] = [0x30, 0x00];
    const KU_DS: [u8; 4] = [0x03, 0x02, 0x07, 0x80];
    const KU_CERT_SIGN: [u8; 4] = [0x03, 0x02, 0x02, 0x04];
    const EKU_SERVER: [u8; 12] = [
        0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01,
    ];
    const SAN_A: [u8; 13] = [
        0x30, 0x0B, 0x82, 0x09, b'a', b'.', b'e', b'x', b'a', b'm', b'p', b'l', b'e',
    ];
    const SKI: [u8; 4] = [0x04, 0x02, 0x01, 0x02];

    /// Serial numbers: only positive, non-zero values are emitted.
    #[test]
    fn serial_must_be_positive() {
        assert!(serial_is_positive(&[1]));
        assert!(serial_is_positive(&[0x00, 0x80]));
        assert!(!serial_is_positive(&[]));
        assert!(!serial_is_positive(&[0]));
        assert!(!serial_is_positive(&[0xFB]));
        assert!(!serial_is_positive(&[0x80, 0x00]));
        for serial in [vec![0], vec![0xFB], vec![]] {
            let b = CertBuilder {
                serial,
                ..builder()
            };
            assert_eq!(b.tbs(&[]), Err(Error::InvalidSerialNumber));
        }
    }

    /// The subject SPKI is validated before signing.
    #[test]
    fn subject_spki_is_validated() {
        let k = PrivateKey::generate(formats_store::key::KeySpec::Ed25519).unwrap();
        let good = k.public_key().to_der().unwrap();
        let mk = |spki: Vec<u8>| CertBuilder {
            spki,
            issuer: crate::testpki::dn("x"),
            subject: crate::testpki::dn("x"),
            ..builder()
        };
        assert!(mk(good.clone()).sign(&k, None).is_ok());
        // Empty, truncated, unknown algorithm.
        assert!(mk(Vec::new()).sign(&k, None).is_err());
        assert!(mk(good[..good.len() - 1].to_vec()).sign(&k, None).is_err());
        let mut unknown = good;
        // 1.3.101.112 (Ed25519) → 1.3.101.99 (unassigned).
        let pos = unknown
            .windows(3)
            .position(|w| w == [0x2B, 0x65, 0x70])
            .unwrap();
        unknown[pos + 2] = 0x63;
        assert!(mk(unknown).sign(&k, None).is_err());
    }

    /// Empty allowlist (default): nothing is copied.
    #[test]
    fn nothing_is_copied_by_default() {
        let mut b = builder();
        let req = [ext(&oids::SUBJECT_ALT_NAME, false, &SAN_A)];
        let r = b
            .apply_requested_extensions(&req, &RequestedExtensionPolicy::default())
            .unwrap();
        assert!(r.applied.is_empty());
        assert_eq!(r.refused[0].1, RefusalReason::NotAllowed);
        assert!(b.extensions.is_empty());
    }

    /// Filtered copy: allowlist, CA-reserved, cA, keyUsage, names, CA
    /// precedence.
    #[test]
    fn filtered_copy_follows_the_policy() {
        fn only_example(n: &GeneralName<'_>) -> bool {
            format!("{n:?}").contains("a.example")
        }
        let policy = RequestedExtensionPolicy {
            allowed: vec![
                oids::SUBJECT_ALT_NAME,
                oids::BASIC_CONSTRAINTS,
                oids::KEY_USAGE,
                oids::EXT_KEY_USAGE,
                oids::SUBJECT_KEY_ID,
            ],
            key_usage_mask: KeyUsage::DIGITAL_SIGNATURE,
            name_check: Some(only_example),
            ..RequestedExtensionPolicy::default()
        };
        let mut b = builder();
        let req = [
            ext(&oids::SUBJECT_ALT_NAME, false, &SAN_A),
            ext(&oids::KEY_USAGE, true, &KU_DS),
            ext(&oids::EXT_KEY_USAGE, false, &EKU_SERVER),
            ext(&oids::SUBJECT_KEY_ID, false, &SKI),
        ];
        let r = b.apply_requested_extensions(&req, &policy).unwrap();
        assert_eq!(r.applied.len(), 3);
        assert_eq!(
            r.refused,
            vec![(
                oids::SUBJECT_KEY_ID.as_bytes().to_vec(),
                RefusalReason::ReservedToCa
            )]
        );
        assert!(b.extensions.iter().any(|e| e.critical && e.value == KU_DS));

        // cA = TRUE without `allow_ca`, keyCertSign outside the mask, value set by
        // the CA (takes precedence), malformed value.
        let mut b = builder();
        b.extensions.push(OwnedExtension {
            oid: oids::EXT_KEY_USAGE.as_bytes().to_vec(),
            critical: false,
            value: EKU_SERVER.to_vec(),
        });
        let bad_san = [0x30, 0x02, 0x05, 0x00];
        let req = [
            ext(&oids::BASIC_CONSTRAINTS, true, &BC_CA),
            ext(&oids::KEY_USAGE, true, &KU_CERT_SIGN),
            ext(&oids::EXT_KEY_USAGE, false, &EKU_SERVER),
            ext(&oids::SUBJECT_ALT_NAME, false, &bad_san),
        ];
        let r = b.apply_requested_extensions(&req, &policy).unwrap();
        let reasons: Vec<RefusalReason> = r.refused.iter().map(|x| x.1).collect();
        assert_eq!(
            reasons,
            [
                RefusalReason::CaNotAllowed,
                RefusalReason::KeyUsageNotAllowed,
                RefusalReason::AlreadySet,
                RefusalReason::Invalid
            ]
        );
        assert_eq!(b.extensions.len(), 1);

        // Leaf (cA absent) accepted; cA = TRUE with `allow_ca`.
        let mut b = builder();
        let leaf = [ext(&oids::BASIC_CONSTRAINTS, true, &BC_LEAF)];
        assert_eq!(
            b.apply_requested_extensions(&leaf, &policy)
                .unwrap()
                .applied
                .len(),
            1
        );
        let ca_ok = RequestedExtensionPolicy {
            allow_ca: true,
            ..policy.clone()
        };
        let mut b = builder();
        let ca = [ext(&oids::BASIC_CONSTRAINTS, true, &BC_CA)];
        assert!(
            b.apply_requested_extensions(&ca, &ca_ok)
                .unwrap()
                .refused
                .is_empty()
        );
    }

    /// Name refused by `name_check`, then fail-closed mode: nothing is added
    /// and issuance fails.
    #[test]
    fn name_check_and_reject_on_refusal() {
        fn refuse_all(_: &GeneralName<'_>) -> bool {
            false
        }
        let mut policy = RequestedExtensionPolicy {
            allowed: vec![oids::SUBJECT_ALT_NAME, oids::EXT_KEY_USAGE],
            name_check: Some(refuse_all),
            ..RequestedExtensionPolicy::default()
        };
        let req = [
            ext(&oids::EXT_KEY_USAGE, false, &EKU_SERVER),
            ext(&oids::SUBJECT_ALT_NAME, false, &SAN_A),
        ];
        let mut b = builder();
        let r = b.apply_requested_extensions(&req, &policy).unwrap();
        assert_eq!(r.refused[0].1, RefusalReason::NameRefused);
        assert_eq!(b.extensions.len(), 1);
        policy.reject_on_refusal = true;
        let mut b = builder();
        assert_eq!(
            b.apply_requested_extensions(&req, &policy),
            Err(Error::RequestedExtensionRefused)
        );
        assert!(b.extensions.is_empty());
    }
}
