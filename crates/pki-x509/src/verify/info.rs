//! Certificate-derived information for verification: equivalent of
//! `ossl_x509v3_cache_extensions` (`EXFLAG_*` flags, key usages,
//! identifiers), `check_ca`, `ossl_x509_likely_issued`, `X509_check_akid`,
//! `check_sig_alg_match` and the purpose checks (`X509_check_purpose`).
//!
//! ## Contract (OpenSSL 4.0, `crypto/x509/v3_purp.c`, documented port)
//!
//! These rules decide which issuer is chosen, which certificate is a CA and
//! which error code is reported: they are observable and ported exactly,
//! including the following edge cases.
//!
//! - An undecodable known extension makes the certificate "invalid"
//!   (`EXFLAG_INVALID`): it is then neither a CA nor a plausible issuer, and
//!   [`CertInfo::self_signed`] fails (OpenSSL internal error,
//!   `X509_V_ERR_UNSPECIFIED`). `keyUsage` with no bit set is invalid.
//! - Empty `subjectAltName` and `extKeyUsage`, or an `authorityKeyIdentifier`
//!   whose issuer and serial number are not paired, are accepted at parse
//!   time (like OpenSSL): strict mode reports them with a dedicated code.
//! - `anyExtendedKeyUsage` satisfies no specific purpose (`xku_reject`).
//!
//! ## Deliberate deviations (§1.7 item 5)
//!
//! - RFC 3779 extensions (`sbgp-ipAddrBlock`, `sbgp-autonomousSysNum`) are
//!   not evaluated: when critical, they fail verification
//!   (`X509_V_ERR_UNHANDLED_CRITICAL_EXTENSION`) instead of being accepted
//!   unchecked.
//! - Proxy certificates (`proxyCertInfo`, RFC 3820) are always rejected
//!   (`X509_V_ERR_PROXY_CERTIFICATES_NOT_ALLOWED`).
//!
//! ## Kept OpenSSL behaviour worth knowing
//!
//! - A CA certificate **without `basicConstraints`** is still a "probable"
//!   CA (`check_ca` 3: v1 self-signed root; 4: `keyUsage` with
//!   `keyCertSign`; 5: `nsCertType` CA bits). Outside `x509_strict` such a
//!   certificate is accepted as a trust anchor and, for the top of the
//!   chain, as its issuer; intermediates must return exactly 1, i.e. carry
//!   `basicConstraints` with `cA = TRUE` (`X509_V_ERR_INVALID_CA`
//!   otherwise). With `x509_strict` every non-leaf certificate needs
//!   `cA = TRUE`. This mirrors OpenSSL and is a documented deviation from
//!   spec §2 ("every CA must carry `BasicConstraints`").

use formats_store::der::{Reader, Tag, Time};
use formats_store::key::PublicKey;
use formats_store::oid::{ObjectIdentifier, Oid};
use formats_store::signature::SignatureAlgorithm;
use formats_store::spki::{AlgorithmIdentifier, SubjectPublicKeyInfo};

use crate::X509;
use crate::certificate::Certificate;
use crate::extension::{
    self, BasicConstraints, DistributionPoint, Extension, NameConstraints, oids,
};
use crate::general_name::{GeneralName, names_in_allow_empty};
use crate::verify::VerifyError;

/// OpenSSL `KU_*` bits (byte 0 of the BIT STRING, then byte 1 shifted).
pub(crate) mod ku {
    /// `KU_DIGITAL_SIGNATURE`.
    pub(crate) const DIGITAL_SIGNATURE: u32 = 0x0080;
    /// `KU_NON_REPUDIATION`.
    pub(crate) const NON_REPUDIATION: u32 = 0x0040;
    /// `KU_KEY_ENCIPHERMENT`.
    pub(crate) const KEY_ENCIPHERMENT: u32 = 0x0020;
    /// `KU_KEY_AGREEMENT`.
    pub(crate) const KEY_AGREEMENT: u32 = 0x0008;
    /// `KU_KEY_CERT_SIGN`.
    pub(crate) const KEY_CERT_SIGN: u32 = 0x0004;
    /// `KU_CRL_SIGN`.
    pub(crate) const CRL_SIGN: u32 = 0x0002;
}

/// OpenSSL `XKU_*` bits (recognized extended usages).
pub(crate) mod xku {
    /// `XKU_SSL_SERVER` (`serverAuth`).
    pub(crate) const SSL_SERVER: u32 = 0x1;
    /// `XKU_SSL_CLIENT` (`clientAuth`).
    pub(crate) const SSL_CLIENT: u32 = 0x2;
    /// `XKU_SMIME` (`emailProtection`).
    pub(crate) const SMIME: u32 = 0x4;
    /// `XKU_CODE_SIGN`.
    pub(crate) const CODE_SIGN: u32 = 0x8;
    /// `XKU_SGC` (Microsoft / Netscape Server Gated Crypto).
    pub(crate) const SGC: u32 = 0x10;
    /// `XKU_OCSP_SIGN`.
    pub(crate) const OCSP_SIGN: u32 = 0x20;
    /// `XKU_TIMESTAMP`.
    pub(crate) const TIMESTAMP: u32 = 0x40;
    /// `XKU_DVCS`.
    pub(crate) const DVCS: u32 = 0x80;
    /// `XKU_ANYEKU`.
    pub(crate) const ANYEKU: u32 = 0x100;
}

/// `NS_*` bits of `nsCertType`.
pub(crate) mod ns {
    /// `NS_SSL_CLIENT`.
    pub(crate) const SSL_CLIENT: u32 = 0x80;
    /// `NS_SSL_SERVER`.
    pub(crate) const SSL_SERVER: u32 = 0x40;
    /// `NS_SMIME`.
    pub(crate) const SMIME: u32 = 0x20;
    /// `NS_SSL_CA`.
    pub(crate) const SSL_CA: u32 = 0x04;
    /// `NS_SMIME_CA`.
    pub(crate) const SMIME_CA: u32 = 0x02;
    /// `NS_ANY_CA`.
    pub(crate) const ANY_CA: u32 = 0x07;
}

/// `nsCertType`.
const NS_CERT_TYPE: Oid = Oid::from_dotted("2.16.840.1.113730.1.1");
/// `proxyCertInfo` (RFC 3820).
const PROXY_CERT_INFO: Oid = Oid::from_dotted("1.3.6.1.5.5.7.1.14");
/// `id-pkix-ocsp-nocheck`.
const OCSP_NOCHECK: Oid = Oid::from_dotted("1.3.6.1.5.5.7.48.1.5");
/// `id-ecPublicKey`.
const EC_PUBLIC_KEY: Oid = Oid::from_dotted("1.2.840.10045.2.1");
/// `md5WithRSAEncryption` (unknown to `formats-store`, proscribed).
const MD5_WITH_RSA: Oid = Oid::from_dotted("1.2.840.113549.1.1.4");

/// Extensions handled by verification (`X509_supported_extension`, without
/// RFC 3779).
fn is_supported(oid: ObjectIdentifier<'_>) -> bool {
    extension::is_supported(oid)
        || oid == NS_CERT_TYPE
        || oid == OCSP_NOCHECK
        || oid == PROXY_CERT_INFO
}

/// Owned `authorityKeyIdentifier`.
#[derive(Clone, Debug, Default)]
pub(crate) struct Akid {
    /// `keyIdentifier`.
    pub(crate) keyid: Option<Vec<u8>>,
    /// `authorityCertIssuer` present.
    pub(crate) has_issuer: bool,
    /// Canonical form of the issuer's first `directoryName`.
    pub(crate) issuer_dirname: Option<Vec<u8>>,
    /// `authorityCertSerialNumber` (INTEGER content).
    pub(crate) serial: Option<Vec<u8>>,
}

/// Certificate-derived information (`ex_flags` and related fields).
#[derive(Clone, Debug)]
pub(crate) struct CertInfo {
    /// Version (0: v1).
    pub(crate) version: u64,
    /// Canonical form of the subject (`X509_NAME_cmp`).
    pub(crate) subject: Vec<u8>,
    /// Canonical form of the issuer.
    pub(crate) issuer: Vec<u8>,
    /// Empty subject.
    pub(crate) subject_empty: bool,
    /// Empty issuer.
    pub(crate) issuer_empty: bool,
    /// Serial number (content).
    pub(crate) serial: Vec<u8>,
    /// Start and end of validity.
    pub(crate) not_before: Time,
    /// End of validity.
    pub(crate) not_after: Time,
    /// `EXFLAG_INVALID`.
    pub(crate) invalid: bool,
    /// `EXFLAG_SI` (issuer = subject).
    pub(crate) self_issued: bool,
    /// `EXFLAG_SS` (presumed self-signed).
    pub(crate) ss: bool,
    /// `EXFLAG_BCONS`.
    pub(crate) bcons: bool,
    /// `EXFLAG_CA`.
    pub(crate) ca: bool,
    /// `ex_pathlen` (`None`: -1).
    pub(crate) pathlen: Option<u64>,
    /// `ex_kusage` if `EXFLAG_KUSAGE`.
    pub(crate) kusage: Option<u32>,
    /// Critical `keyUsage`.
    pub(crate) ku_critical: bool,
    /// `ex_xkusage` if `EXFLAG_XKUSAGE`.
    pub(crate) xkusage: Option<u32>,
    /// Critical `extKeyUsage`.
    pub(crate) eku_critical: bool,
    /// `ex_nscert` if `EXFLAG_NSCERT`.
    pub(crate) nscert: Option<u32>,
    /// `EXFLAG_PROXY`.
    pub(crate) proxy: bool,
    /// `EXFLAG_CRITICAL` (unhandled critical extension).
    pub(crate) critical_unhandled: bool,
    /// `subjectKeyIdentifier`.
    pub(crate) skid: Option<Vec<u8>>,
    /// `authorityKeyIdentifier`.
    pub(crate) akid: Option<Akid>,
    /// `subjectAltName`: number of names if present.
    pub(crate) san: Option<usize>,
    /// Name constraints present.
    pub(crate) has_nc: bool,
    /// `cRLDistributionPoints` value (decodable) if present.
    pub(crate) crldp: Option<Vec<u8>>,
    /// `freshestCRL` present (`EXFLAG_FRESHEST`).
    pub(crate) freshest: bool,
    /// Number of extensions.
    pub(crate) ext_count: usize,
    /// EC public key with explicit parameters (`check_curve`).
    pub(crate) ec_explicit: bool,
    /// Public key (absent if undecodable, unsupported or refused by the key
    /// policy).
    pub(crate) key: Option<PublicKey>,
    /// Family of a well-formed key refused by the key policy (RSA below
    /// 2048 bits, removed curve: decisions.md §1.9, §1.12). Such a key is
    /// "present" for issuer matching, like OpenSSL which decodes it, and
    /// reported as too weak (`EE_KEY_TOO_SMALL` / `CA_KEY_TOO_SMALL`).
    pub(crate) weak_key: Option<WeakKey>,
    /// Result of `check_sig_alg_match(issuer key, this certificate)`
    /// precomputed for this certificate's signature algorithm.
    pub(crate) sig_alg: Option<SigAlgKind>,
}

/// Family of a subject key refused by the key policy (for
/// `check_sig_alg_match`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WeakKey {
    /// `rsaEncryption` below 2048 bits.
    Rsa,
    /// `id-RSASSA-PSS` below 2048 bits.
    RsaPss,
    /// `id-ecPublicKey` on a removed named curve.
    Ec,
}

/// Family of a key refused by the key policy: the SPKI is well formed, its
/// algorithm is RSA or EC (named curve) and decoding failed with
/// `Prohibited`.
fn weak_key_family(spki: &[u8], err: &crate::Error) -> Option<WeakKey> {
    if !matches!(
        err,
        crate::Error::Format(formats_store::Error::Crypto(
            crypto_core::Error::Prohibited { .. }
        ))
    ) {
        return None;
    }
    let s = SubjectPublicKeyInfo::parse(spki).ok()?;
    let o = s.algorithm.oid;
    if o == formats_store::oid::RSA_ENCRYPTION {
        Some(WeakKey::Rsa)
    } else if o == formats_store::oid::RSASSA_PSS {
        Some(WeakKey::RsaPss)
    } else if o == EC_PUBLIC_KEY && s.algorithm.params.is_some_and(|p| p.tag == Tag::OID) {
        Some(WeakKey::Ec)
    } else {
        None
    }
}

/// Signature algorithm family of a certificate (for
/// `check_sig_alg_match`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SigAlgKind {
    /// Recognised algorithm.
    Known(SignatureAlgorithm),
    /// `md5WithRSAEncryption` or `sha1WithRSAEncryption`: RSA family recognized
    /// for issuer lookup, signature rejected at verification
    /// (`CA_MD_TOO_WEAK`, §1.9 and §1.11).
    WeakRsa,
    /// `ecdsa-with-SHA1`: EC family recognized, signature rejected
    /// (`CA_MD_TOO_WEAK`, §1.11).
    WeakEcdsa,
}

/// Reads `keyUsage` like OpenSSL: byte 0, then byte 1 shifted by 8 bits.
fn raw_key_usage(value: &[u8]) -> Option<u32> {
    let mut r = Reader::new(value);
    let b = r.bit_string().ok()?;
    r.finish().ok()?;
    let raw = b.raw_bytes();
    let lo = u32::from(raw.first().copied().unwrap_or(0));
    let hi = u32::from(raw.get(1).copied().unwrap_or(0));
    Some(lo | (hi << 8))
}

/// Reads `extKeyUsage` (empty list allowed) as `XKU_*` bits.
fn raw_ext_key_usage(value: &[u8]) -> Option<u32> {
    let mut r = Reader::new(value);
    let mut s = r.sequence().ok()?;
    r.finish().ok()?;
    let mut bits = 0;
    while !s.is_empty() {
        let o = s.oid().ok()?;
        bits |= match () {
            () if o == oids::SERVER_AUTH => xku::SSL_SERVER,
            () if o == oids::CLIENT_AUTH => xku::SSL_CLIENT,
            () if o == oids::EMAIL_PROTECTION => xku::SMIME,
            () if o == oids::CODE_SIGNING => xku::CODE_SIGN,
            () if o == Oid::from_dotted("1.3.6.1.4.1.311.10.3.3")
                || o == Oid::from_dotted("2.16.840.1.113730.4.1") =>
            {
                xku::SGC
            }
            () if o == oids::OCSP_SIGNING => xku::OCSP_SIGN,
            () if o == oids::TIME_STAMPING => xku::TIMESTAMP,
            () if o == Oid::from_dotted("1.3.6.1.5.5.7.3.10") => xku::DVCS,
            () if o == oids::ANY_EKU => xku::ANYEKU,
            () => 0,
        };
    }
    Some(bits)
}

/// Reads `authorityKeyIdentifier` without requiring the issuer / serial pair.
fn raw_akid(value: &[u8]) -> Option<Akid> {
    let mut r = Reader::new(value);
    let t = r.read(Tag::SEQUENCE).ok()?;
    r.finish().ok()?;
    let mut s = r.enter(&t).ok()?;
    let keyid = s
        .read_optional(Tag::context(0, false))
        .ok()?
        .map(|t| t.value.to_vec());
    let mut akid = Akid {
        keyid,
        ..Akid::default()
    };
    if let Some(t) = s.read_optional(Tag::context(1, true)).ok()? {
        let names = names_in_allow_empty(&s, &t).ok()?;
        akid.has_issuer = true;
        akid.issuer_dirname = extension::first_directory_name(&names)
            .map(crate::display::name_canonical)
            .transpose()
            .ok()?;
    }
    akid.serial = s
        .read_optional(Tag::context(2, false))
        .ok()?
        .map(|t| t.value.to_vec());
    s.finish().ok()?;
    Some(akid)
}

/// Number of names in a `subjectAltName` (empty list allowed).
fn raw_san_len(value: &[u8]) -> Option<usize> {
    let mut r = Reader::new(value);
    let t = r.read(Tag::SEQUENCE).ok()?;
    r.finish().ok()?;
    names_in_allow_empty(&r, &t).ok().map(|v| v.len())
}

/// True if the SPKI is an EC key with explicit parameters (`check_curve`).
fn spki_ec_explicit(spki: &[u8]) -> bool {
    SubjectPublicKeyInfo::parse(spki).is_ok_and(|s| {
        s.algorithm.oid == EC_PUBLIC_KEY
            && s.algorithm.params.is_some_and(|p| p.tag == Tag::SEQUENCE)
    })
}

/// Signature algorithm family, `None` if unknown (code
/// `X509_V_ERR_UNSUPPORTED_SIGNATURE_ALGORITHM`).
fn sig_alg_kind(alg: &AlgorithmIdentifier<'_>) -> Option<SigAlgKind> {
    if alg.oid == MD5_WITH_RSA || alg.oid == formats_store::oid::SHA1_WITH_RSA {
        return Some(SigAlgKind::WeakRsa);
    }
    if alg.oid == formats_store::oid::ECDSA_WITH_SHA1 {
        return Some(SigAlgKind::WeakEcdsa);
    }
    SignatureAlgorithm::from_algorithm(alg)
        .ok()
        .map(SigAlgKind::Known)
}

/// `check_sig_alg_match(issuer_key, subject)`; `weak`: family of an issuer
/// key refused by the key policy (matched on its family only).
pub(crate) fn check_sig_alg_match(
    issuer_key: Option<&PublicKey>,
    weak: Option<WeakKey>,
    subject_alg: Option<SigAlgKind>,
) -> VerifyError {
    let Some(alg) = subject_alg else {
        return if issuer_key.is_none() && weak.is_none() {
            VerifyError::NO_ISSUER_PUBLIC_KEY
        } else {
            VerifyError::UNSUPPORTED_SIGNATURE_ALGORITHM
        };
    };
    let Some(key) = issuer_key else {
        let ok = match (weak, alg) {
            (None, _) => return VerifyError::NO_ISSUER_PUBLIC_KEY,
            (
                Some(WeakKey::Rsa),
                SigAlgKind::WeakRsa
                | SigAlgKind::Known(SignatureAlgorithm::RsaPkcs1(_) | SignatureAlgorithm::RsaPss(_)),
            )
            | (Some(WeakKey::RsaPss), SigAlgKind::Known(SignatureAlgorithm::RsaPss(_)))
            | (
                Some(WeakKey::Ec),
                SigAlgKind::WeakEcdsa | SigAlgKind::Known(SignatureAlgorithm::Ecdsa(_)),
            ) => true,
            _ => false,
        };
        return if ok {
            VerifyError::OK
        } else {
            VerifyError::SIGNATURE_ALGORITHM_MISMATCH
        };
    };
    let ok = match (alg, key) {
        (SigAlgKind::WeakRsa | SigAlgKind::Known(SignatureAlgorithm::RsaPkcs1(_)), k) => {
            matches!(k, PublicKey::Rsa(_))
        }
        (SigAlgKind::Known(SignatureAlgorithm::RsaPss(_)), k) => {
            matches!(k, PublicKey::Rsa(_) | PublicKey::RsaPss { .. })
        }
        (
            SigAlgKind::WeakEcdsa | SigAlgKind::Known(SignatureAlgorithm::Ecdsa(_)),
            PublicKey::Ec(_),
        ) => true,
        (SigAlgKind::Known(SignatureAlgorithm::Ed25519), PublicKey::Ed25519(_))
        | (SigAlgKind::Known(SignatureAlgorithm::Ed448), PublicKey::Ed448(_)) => true,
        (
            SigAlgKind::Known(
                a @ (SignatureAlgorithm::MlDsa(_)
                | SignatureAlgorithm::SlhDsa(_)
                | SignatureAlgorithm::Hss
                | SignatureAlgorithm::Xmss
                | SignatureAlgorithm::XmssMt
                | SignatureAlgorithm::CompositeMlDsa(_)
                | SignatureAlgorithm::FnDsa(_)),
            ),
            k,
        ) => SignatureAlgorithm::default_for(k).is_ok_and(|d| d == a),
        _ => false,
    };
    if ok {
        VerifyError::OK
    } else {
        VerifyError::SIGNATURE_ALGORITHM_MISMATCH
    }
}

impl CertInfo {
    /// Computes a certificate's information (`None` only if its DER no longer
    /// parses, which [`X509`] construction prevents).
    pub(crate) fn new(x: &X509) -> Option<Self> {
        x.cert().ok().map(|c| Self::from_cert(&c))
    }

    /// `ossl_x509v3_cache_extensions`.
    fn from_cert(c: &Certificate<'_>) -> Self {
        let mut invalid = false;
        let canon = |n: &crate::name::Name<'_>, invalid: &mut bool| {
            crate::display::name_canonical(n).unwrap_or_else(|_| {
                *invalid = true;
                Vec::new()
            })
        };
        let subject = canon(&c.subject, &mut invalid);
        let issuer = canon(&c.issuer, &mut invalid);
        let find = |o: Oid| -> Option<&Extension<'_>> { c.extension(o) };

        let (mut bcons, mut ca, mut pathlen) = (false, false, None);
        if let Some(e) = find(oids::BASIC_CONSTRAINTS) {
            match BasicConstraints::parse(e.value) {
                Ok(b) => {
                    bcons = true;
                    ca = b.ca;
                    pathlen = b.path_len;
                }
                Err(_) => invalid = true,
            }
        }
        let proxy = find(PROXY_CERT_INFO).is_some();
        let (mut kusage, mut ku_critical) = (None, false);
        if let Some(e) = find(oids::KEY_USAGE) {
            match raw_key_usage(e.value) {
                Some(v) => {
                    kusage = Some(v);
                    ku_critical = e.critical;
                    if v == 0 {
                        invalid = true;
                    }
                }
                None => invalid = true,
            }
        }
        let (mut xkusage, mut eku_critical) = (None, false);
        if let Some(e) = find(oids::EXT_KEY_USAGE) {
            match raw_ext_key_usage(e.value) {
                Some(v) => {
                    xkusage = Some(v);
                    eku_critical = e.critical;
                }
                None => invalid = true,
            }
        }
        let mut nscert = None;
        if let Some(e) = find(NS_CERT_TYPE) {
            match raw_key_usage(e.value) {
                Some(v) => nscert = Some(v & 0xFF),
                None => invalid = true,
            }
        }
        let mut skid = None;
        if let Some(e) = find(oids::SUBJECT_KEY_ID) {
            match extension::subject_key_id(e.value) {
                Ok(k) => {
                    skid = Some(k.to_vec());
                }
                Err(_) => invalid = true,
            }
        }
        let mut akid = None;
        if let Some(e) = find(oids::AUTHORITY_KEY_ID) {
            match raw_akid(e.value) {
                Some(a) => {
                    akid = Some(a);
                }
                None => invalid = true,
            }
        }
        let mut san = None;
        if let Some(e) = find(oids::SUBJECT_ALT_NAME) {
            match raw_san_len(e.value) {
                Some(n) => {
                    san = Some(n);
                }
                None => invalid = true,
            }
        }
        let mut has_nc = false;
        if let Some(e) = find(oids::NAME_CONSTRAINTS) {
            match NameConstraints::parse(e.value) {
                Ok(_) => has_nc = true,
                Err(_) => invalid = true,
            }
        }
        let mut crldp = None;
        if let Some(e) = find(oids::CRL_DISTRIBUTION_POINTS) {
            if DistributionPoint::parse_list(e.value).is_ok() {
                crldp = Some(e.value.to_vec());
            } else {
                invalid = true;
            }
        }
        let freshest = find(oids::FRESHEST_CRL).is_some();
        let critical_unhandled = c
            .extensions
            .iter()
            .any(|e| e.critical && !is_supported(e.oid));
        let (key, weak_key) = match c.public_key() {
            Ok(k) => (Some(k), None),
            Err(e) => (None, weak_key_family(c.spki, &e)),
        };
        let sig_alg = sig_alg_kind(&c.signature_algorithm);

        let mut info = Self {
            version: c.version,
            subject,
            issuer,
            subject_empty: c.subject.is_empty(),
            issuer_empty: c.issuer.is_empty(),
            serial: c.serial.to_vec(),
            not_before: c.not_before,
            not_after: c.not_after,
            invalid,
            self_issued: false,
            ss: false,
            bcons,
            ca,
            pathlen,
            kusage,
            ku_critical,
            xkusage,
            eku_critical,
            nscert,
            proxy,
            critical_unhandled,
            skid,
            akid,
            san,
            has_nc,
            crldp,
            freshest,
            ext_count: c.extensions.len(),
            ec_explicit: spki_ec_explicit(c.spki),
            key,
            weak_key,
            sig_alg,
        };
        if info.subject == info.issuer {
            info.self_issued = true;
            let keyids_match = match (&info.akid, &info.skid) {
                (Some(Akid { keyid: Some(k), .. }), Some(s)) => k == s,
                _ => true,
            };
            info.ss = keyids_match
                && check_akid(&info, info.akid.as_ref()).is_ok()
                && check_sig_alg_match(info.key.as_ref(), info.weak_key, info.sig_alg).is_ok();
        }
        info
    }

    /// `X509_self_signed(x, 0)`: `None` for an invalid certificate (-1).
    pub(crate) const fn self_signed(&self) -> Option<bool> {
        if (self.key.is_none() && self.weak_key.is_none()) || self.invalid {
            None
        } else {
            Some(self.ss)
        }
    }

    /// `check_key_level` with OpenTLS's fixed floor: the key is decodable
    /// and allowed by the key policy (RSA ≥ 2048 bits, retained curves and
    /// families). Like OpenSSL, an undecodable key fails the level.
    pub(crate) const fn key_level_ok(&self) -> bool {
        self.key.is_some()
    }

    /// Whether the certificate's key or signature algorithm is experimental
    /// (provisional identifiers, FN-DSA: decisions.md §1.36), refused
    /// unless [`super::VerifyParams::experimental_fn_dsa`] is set.
    pub(crate) fn is_experimental(&self) -> bool {
        self.key
            .as_ref()
            .is_some_and(formats_store::experimental::is_experimental_key)
            || matches!(
                &self.sig_alg,
                Some(SigAlgKind::Known(a)) if formats_store::experimental::is_experimental_signature(a)
            )
    }

    /// `ku_reject(x, usage)`.
    pub(crate) fn ku_reject(&self, usage: u32) -> bool {
        self.kusage.is_some_and(|k| k & usage == 0)
    }

    /// `xku_reject(x, usage)`.
    fn xku_reject(&self, usage: u32) -> bool {
        self.xkusage.is_some_and(|k| k & usage == 0)
    }

    /// `ns_reject(x, usage)`.
    fn ns_reject(&self, usage: u32) -> bool {
        self.nscert.is_some_and(|k| k & usage == 0)
    }

    /// `check_ca` (0: not a CA; 1: CA; 3: v1 root; 4: `keyUsage` with
    /// `keyCertSign` without `basicConstraints`; 5: `nsCertType`).
    fn check_ca_raw(&self) -> i32 {
        if self.ku_reject(ku::KEY_CERT_SIGN) {
            return 0;
        }
        if self.bcons {
            i32::from(self.ca)
        } else if self.version == 0 && self.ss {
            3
        } else if self.kusage.is_some() {
            4
        } else if self.nscert.is_some_and(|n| n & ns::ANY_CA != 0) {
            5
        } else {
            0
        }
    }

    /// `X509_check_ca` (0 for an invalid certificate).
    pub(crate) fn check_ca(&self) -> i32 {
        if self.invalid { 0 } else { self.check_ca_raw() }
    }

    /// `check_ssl_ca`.
    fn check_ssl_ca(&self) -> i32 {
        let r = self.check_ca_raw();
        if r == 0 {
            return 0;
        }
        i32::from(r != 5 || self.nscert.is_some_and(|n| n & ns::SSL_CA != 0))
    }

    /// `purpose_smime`.
    fn purpose_smime(&self, non_leaf: bool) -> i32 {
        if self.xku_reject(xku::SMIME) {
            return 0;
        }
        if non_leaf {
            let r = self.check_ca_raw();
            if r == 0 {
                return 0;
            }
            return if r != 5 || self.nscert.is_some_and(|n| n & ns::SMIME_CA != 0) {
                r
            } else {
                0
            };
        }
        match self.nscert {
            Some(n) if n & ns::SMIME != 0 => 1,
            Some(n) => i32::from(n & ns::SSL_CLIENT != 0) * 2,
            None => 1,
        }
    }

    /// `X509_check_purpose(x, purpose, non_leaf)` (-1: invalid
    /// certificate).
    pub(crate) fn check_purpose(&self, purpose: super::Purpose, non_leaf: bool) -> i32 {
        use super::Purpose as P;
        if self.invalid {
            return -1;
        }
        match purpose {
            P::SslClient => {
                if self.xku_reject(xku::SSL_CLIENT) {
                    0
                } else if non_leaf {
                    self.check_ssl_ca()
                } else {
                    i32::from(
                        !self.ku_reject(ku::DIGITAL_SIGNATURE | ku::KEY_AGREEMENT)
                            && !self.ns_reject(ns::SSL_CLIENT),
                    )
                }
            }
            P::SslServer | P::NsSslServer => {
                let r = if self.xku_reject(xku::SSL_SERVER | xku::SGC) {
                    0
                } else if non_leaf {
                    self.check_ssl_ca()
                } else {
                    i32::from(
                        !self.ns_reject(ns::SSL_SERVER)
                            && !self.ku_reject(
                                ku::DIGITAL_SIGNATURE | ku::KEY_ENCIPHERMENT | ku::KEY_AGREEMENT,
                            ),
                    )
                };
                if purpose == P::NsSslServer && r != 0 && !non_leaf {
                    if self.ku_reject(ku::KEY_ENCIPHERMENT) {
                        0
                    } else {
                        r
                    }
                } else {
                    r
                }
            }
            P::SmimeSign | P::SmimeEncrypt => {
                let r = self.purpose_smime(non_leaf);
                if r == 0 || non_leaf {
                    return r;
                }
                let need = if purpose == P::SmimeSign {
                    ku::DIGITAL_SIGNATURE | ku::NON_REPUDIATION
                } else {
                    ku::KEY_ENCIPHERMENT
                };
                if self.ku_reject(need) { 0 } else { r }
            }
            P::CrlSign => {
                if non_leaf {
                    let r = self.check_ca_raw();
                    if r == 2 { 0 } else { r }
                } else {
                    i32::from(!self.ku_reject(ku::CRL_SIGN))
                }
            }
            P::Any => 1,
            P::OcspHelper => {
                if non_leaf {
                    self.check_ca_raw()
                } else {
                    1
                }
            }
            P::TimestampSign => {
                if non_leaf {
                    return self.check_ca_raw();
                }
                let allowed = ku::NON_REPUDIATION | ku::DIGITAL_SIGNATURE;
                if self
                    .kusage
                    .is_some_and(|k| k & !allowed != 0 || k & allowed == 0)
                {
                    return 0;
                }
                if self.xkusage != Some(xku::TIMESTAMP) {
                    return 0;
                }
                i32::from(self.eku_critical)
            }
            P::CodeSign => {
                if non_leaf {
                    return self.check_ca_raw();
                }
                let Some(k) = self.kusage else { return 0 };
                if k & ku::DIGITAL_SIGNATURE == 0
                    || k & (ku::KEY_CERT_SIGN | ku::CRL_SIGN) != 0
                    || !self.ku_critical
                {
                    return 0;
                }
                let Some(x) = self.xkusage else { return 0 };
                i32::from(x & xku::CODE_SIGN != 0 && x & (xku::ANYEKU | xku::SSL_SERVER) == 0)
            }
        }
    }
}

/// `X509_check_akid(issuer, akid)`.
pub(crate) fn check_akid(issuer: &CertInfo, akid: Option<&Akid>) -> VerifyError {
    let Some(a) = akid else {
        return VerifyError::OK;
    };
    if let (Some(k), Some(s)) = (&a.keyid, &issuer.skid)
        && k != s
    {
        return VerifyError::AKID_SKID_MISMATCH;
    }
    if a.serial.as_ref().is_some_and(|s| *s != issuer.serial) {
        return VerifyError::AKID_ISSUER_SERIAL_MISMATCH;
    }
    if a.issuer_dirname
        .as_ref()
        .is_some_and(|n| *n != issuer.issuer)
    {
        return VerifyError::AKID_ISSUER_SERIAL_MISMATCH;
    }
    VerifyError::OK
}

/// `ossl_x509_likely_issued(issuer, subject)`; `same`: both are the same
/// object (or the same certificate).
pub(crate) fn likely_issued(issuer: &CertInfo, subject: &CertInfo, same: bool) -> VerifyError {
    if issuer.subject != subject.issuer {
        return VerifyError::SUBJECT_ISSUER_MISMATCH;
    }
    if issuer.invalid || subject.invalid {
        return VerifyError::UNSPECIFIED;
    }
    if same || (issuer.issuer == subject.issuer && issuer.serial == subject.serial) {
        return if issuer.ss {
            VerifyError::OK
        } else {
            VerifyError::CERT_SIGNATURE_FAILURE
        };
    }
    let r = check_akid(issuer, subject.akid.as_ref());
    if !r.is_ok() {
        return r;
    }
    check_sig_alg_match(issuer.key.as_ref(), issuer.weak_key, subject.sig_alg)
}

/// `ossl_x509_signing_allowed(issuer, subject)`.
pub(crate) fn signing_allowed(issuer: &CertInfo, subject: &CertInfo) -> VerifyError {
    if subject.proxy {
        if issuer.ku_reject(ku::DIGITAL_SIGNATURE) {
            return VerifyError::KEYUSAGE_NO_DIGITAL_SIGNATURE;
        }
    } else if issuer.ku_reject(ku::KEY_CERT_SIGN) {
        return VerifyError::KEYUSAGE_NO_CERTSIGN;
    }
    VerifyError::OK
}

/// Subject alternative names (for name constraints).
pub(crate) fn subject_alt_names<'a>(c: &Certificate<'a>) -> Vec<GeneralName<'a>> {
    c.extension(oids::SUBJECT_ALT_NAME)
        .and_then(|e| {
            let mut r = Reader::new(e.value);
            let t = r.read(Tag::SEQUENCE).ok()?;
            names_in_allow_empty(&r, &t).ok()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::testpki;
    use crate::verify::Purpose;
    use crypto_core::digest::DigestAlgorithm;

    /// Derived flags of an in-process chain.
    #[test]
    fn cert_info_flags() {
        let (root, int, leaf) = testpki::chain();
        let (r, i, l) = (
            CertInfo::new(&root).unwrap(),
            CertInfo::new(&int).unwrap(),
            CertInfo::new(&leaf).unwrap(),
        );
        assert_eq!(r.self_signed(), Some(true));
        assert_eq!(i.self_signed(), Some(false));
        assert_eq!((r.check_ca(), i.check_ca(), l.check_ca()), (1, 1, 0));
        assert!(r.key_level_ok() && l.key_level_ok());
        assert_eq!(l.check_purpose(Purpose::SslServer, false), 1);
        assert_eq!(l.check_purpose(Purpose::SslClient, false), 0);
        assert_eq!(l.check_purpose(Purpose::CodeSign, false), 0);
        assert!(likely_issued(&i, &l, false).is_ok());
        assert_eq!(
            likely_issued(&r, &l, false),
            VerifyError::SUBJECT_ISSUER_MISMATCH
        );
        assert!(signing_allowed(&i, &l).is_ok());
        assert_eq!(signing_allowed(&l, &l), VerifyError::KEYUSAGE_NO_CERTSIGN);
    }

    /// Keys refused by the policy match their family only.
    #[test]
    fn weak_key_family_matching() {
        let rsa = Some(SigAlgKind::Known(SignatureAlgorithm::RsaPkcs1(
            DigestAlgorithm::Sha256,
        )));
        let ecdsa = Some(SigAlgKind::Known(SignatureAlgorithm::Ecdsa(
            DigestAlgorithm::Sha256,
        )));
        assert!(check_sig_alg_match(None, Some(WeakKey::Rsa), rsa).is_ok());
        assert!(check_sig_alg_match(None, Some(WeakKey::Ec), ecdsa).is_ok());
        assert!(check_sig_alg_match(None, Some(WeakKey::Ec), Some(SigAlgKind::WeakEcdsa)).is_ok());
        assert_eq!(
            check_sig_alg_match(None, Some(WeakKey::Ec), rsa),
            VerifyError::SIGNATURE_ALGORITHM_MISMATCH
        );
        assert_eq!(
            check_sig_alg_match(None, Some(WeakKey::RsaPss), rsa),
            VerifyError::SIGNATURE_ALGORITHM_MISMATCH
        );
        assert_eq!(
            check_sig_alg_match(None, None, rsa),
            VerifyError::NO_ISSUER_PUBLIC_KEY
        );
        assert_eq!(
            check_sig_alg_match(None, Some(WeakKey::Rsa), None),
            VerifyError::UNSUPPORTED_SIGNATURE_ALGORITHM
        );
        let e = crate::Error::Format(formats_store::Error::Crypto(
            crypto_core::Error::Prohibited {
                algorithm: "RSA",
                reason: "test",
            },
        ));
        assert_eq!(weak_key_family(&[], &e), None);
        assert_eq!(weak_key_family(&[], &crate::Error::InvalidName), None);
    }
}
