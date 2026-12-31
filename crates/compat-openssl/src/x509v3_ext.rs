//! Typed X.509 v3 extensions (v1 targets, worker 4): `X509_get_ext_d2i`,
//! `X509V3_EXT_d2i`, the public OpenSSL structures they return
//! (`GENERAL_NAME`, `BASIC_CONSTRAINTS`, `ACCESS_DESCRIPTION`,
//! `DIST_POINT`…), their `*_free` functions, `GENERAL_NAME_print`,
//! `X509V3_EXT_print`, `X509_get1_ocsp` / `X509_email_free`.
//!
//! The structures are public in OpenSSL 4.0's `x509v3.h` and read field by
//! field by callers (curl, Python's `_ssl`, mod_ssl read `gen->type`,
//! `gen->d.ia5`, `ad->location`, `dp->distpoint->name.fullname`…): their
//! layout is reproduced (`#[repr(C)]`). Their leaves are this library's
//! objects (`ASN1_STRING`, `ASN1_OBJECT`, `X509_NAME`, `ASN1_TYPE`), read
//! through accessors (`ASN1_STRING` is opaque in OpenSSL 4.0). Decoding is
//! `pki-x509`'s (strict DER); this module only builds the C objects.
//!
//! Decoded types: subject / issuer alternative names and `certificateIssuer`
//! (`GENERAL_NAMES`), `basicConstraints`, authority / subject information
//! access, CRL distribution points and `freshestCRL`, `subjectKeyIdentifier`
//! (`ASN1_OCTET_STRING`), `keyUsage` (`ASN1_BIT_STRING`), `extKeyUsage`
//! (`STACK_OF(ASN1_OBJECT)`), TLS feature (`STACK_OF(ASN1_INTEGER)`),
//! `authorityKeyIdentifier` (`AUTHORITY_KEYID`), `cRLNumber`
//! (`ASN1_INTEGER`; HAProxy, `X509_CRL_get_ext_d2i`). Any other extension
//! gives `NULL` (deviation: OpenSSL also decodes policies, name
//! constraints…, whose `*_free` functions are not exported).

use core::ffi::{c_char, c_int, c_ulong, c_void};

use formats_store::der::{Reader, Tag};
use pki_x509::display::{self, ExtPrint};
use pki_x509::extension::{
    AccessDescription, AuthorityKeyId, BasicConstraints, DistributionPoint, DistributionPointName,
};
use pki_x509::general_name::{GeneralName, parse_general_names};

use crate::asn1::{self, AsnString};
use crate::asn1_type::{ASN1_TYPE_free, AsnType};
use crate::bio::{Bio, bio_mut};
use crate::crl::{X509Crl, crl};
use crate::ffi;
use crate::obj::{self, AsnObject};
#[cfg(test)]
use crate::stack::stack;
use crate::stack::{OPENSSL_sk_pop_free, Stack, new_stack};
use crate::x509::{X509, X509Ext, X509Name, x509};

/// `GEN_*` types.
mod gen_type {
    use core::ffi::c_int;
    /// `GEN_OTHERNAME`.
    pub(super) const OTHERNAME: c_int = 0;
    /// `GEN_EMAIL`.
    pub(super) const EMAIL: c_int = 1;
    /// `GEN_DNS`.
    pub(super) const DNS: c_int = 2;
    /// `GEN_X400`.
    pub(super) const X400: c_int = 3;
    /// `GEN_DIRNAME`.
    pub(super) const DIRNAME: c_int = 4;
    /// `GEN_EDIPARTY`.
    pub(super) const EDIPARTY: c_int = 5;
    /// `GEN_URI`.
    pub(super) const URI: c_int = 6;
    /// `GEN_IPADD`.
    pub(super) const IPADD: c_int = 7;
    /// `GEN_RID`.
    pub(super) const RID: c_int = 8;
}

/// Extension NIDs decoded here.
mod nid {
    use core::ffi::c_int;
    /// `NID_subject_key_identifier`.
    pub(super) const SKID: c_int = 82;
    /// `NID_key_usage`.
    pub(super) const KEY_USAGE: c_int = 83;
    /// `NID_subject_alt_name`.
    pub(super) const SAN: c_int = 85;
    /// `NID_issuer_alt_name`.
    pub(super) const IAN: c_int = 86;
    /// `NID_basic_constraints`.
    pub(super) const BASIC_CONSTRAINTS: c_int = 87;
    /// `NID_crl_number`.
    pub(super) const CRL_NUMBER: c_int = 88;
    /// `NID_authority_key_identifier`.
    pub(super) const AKID: c_int = 90;
    /// `NID_crl_distribution_points`.
    pub(super) const CRL_DP: c_int = 103;
    /// `NID_ext_key_usage`.
    pub(super) const EKU: c_int = 126;
    /// `NID_info_access`.
    pub(super) const AIA: c_int = 177;
    /// `NID_ad_OCSP`.
    pub(super) const AD_OCSP: c_int = 178;
    /// `NID_sinfo_access`.
    pub(super) const SIA: c_int = 398;
    /// `NID_certificate_issuer`.
    pub(super) const CERT_ISSUER: c_int = 771;
    /// `NID_freshest_crl`.
    pub(super) const FRESHEST_CRL: c_int = 857;
    /// `NID_tlsfeature`.
    pub(super) const TLS_FEATURE: c_int = 1020;
}

/// `V_ASN1_IA5STRING`.
const V_ASN1_IA5STRING: c_int = 22;
/// `V_ASN1_SEQUENCE`.
const V_ASN1_SEQUENCE: c_int = 16;
/// `X509V3_EXT_UNKNOWN_MASK`.
const EXT_UNKNOWN_MASK: c_ulong = 0xF << 16;
/// `X509V3_EXT_ERROR_UNKNOWN`.
const EXT_ERROR_UNKNOWN: c_ulong = 1 << 16;

// ---------------------------------------------------------------------------
// Structures
// ---------------------------------------------------------------------------

/// `OTHERNAME`.
#[repr(C)]
pub struct OtherName {
    /// `type_id`.
    type_id: *mut AsnObject,
    /// `value`.
    value: *mut AsnType,
}

/// `EDIPARTYNAME` (fields left null: `ediPartyName` is kept raw).
#[repr(C)]
pub struct EdiPartyName {
    /// `nameAssigner`.
    name_assigner: *mut AsnString,
    /// `partyName`.
    party_name: *mut AsnString,
}

/// `GENERAL_NAME`: OpenSSL's public fields (`type`, union `d`), then the
/// DER of the name (printing).
#[repr(C)]
pub struct GeneralNameC {
    /// `GEN_*`.
    kind: c_int,
    /// Union `d` (owned object, by `kind`).
    d: *mut c_void,
    /// DER of the name.
    der: Vec<u8>,
}

impl GeneralNameC {
    /// C object of a decoded name; `None` if an element cannot be built.
    fn new(g: &GeneralName<'_>) -> Option<Self> {
        let der = g.to_der().ok()?;
        let (kind, d): (c_int, *mut c_void) = match g {
            GeneralName::OtherName { oid, value } => {
                let v = AsnType::from_tlv(value)?;
                let o = OtherName {
                    type_id: obj::object_for(oid.as_bytes()),
                    value: ffi::into_raw(v),
                };
                (gen_type::OTHERNAME, ffi::into_raw(o).cast())
            }
            GeneralName::Rfc822(s) => (gen_type::EMAIL, ia5(s.as_bytes())),
            GeneralName::Dns(s) => (gen_type::DNS, ia5(s.as_bytes())),
            GeneralName::Uri(s) => (gen_type::URI, ia5(s.as_bytes())),
            GeneralName::X400(v) => (
                gen_type::X400,
                ffi::into_raw(AsnString::new(V_ASN1_SEQUENCE, v)).cast(),
            ),
            GeneralName::Directory(n) => {
                let p = X509Name::from_der_raw(n.raw);
                if p.is_null() {
                    return None;
                }
                (gen_type::DIRNAME, p.cast())
            }
            GeneralName::EdiParty(_) => (
                gen_type::EDIPARTY,
                ffi::into_raw(EdiPartyName {
                    name_assigner: core::ptr::null_mut(),
                    party_name: core::ptr::null_mut(),
                })
                .cast(),
            ),
            GeneralName::Ip(v) => (
                gen_type::IPADD,
                ffi::into_raw(AsnString::new(asn1::V_ASN1_OCTET_STRING, v)).cast(),
            ),
            GeneralName::RegisteredId(o) => (gen_type::RID, obj::object_for(o.as_bytes()).cast()),
            _ => return None,
        };
        Some(Self { kind, d, der })
    }
}

/// New `ASN1_IA5STRING`.
fn ia5(b: &[u8]) -> *mut c_void {
    ffi::into_raw(AsnString::new(V_ASN1_IA5STRING, b)).cast()
}

impl Drop for GeneralNameC {
    fn drop(&mut self) {
        let d = self.d;
        match self.kind {
            gen_type::OTHERNAME => {
                // SAFETY: owned `OTHERNAME` (or null), freed once.
                if let Some(o) = unsafe { d.cast::<OtherName>().as_mut() } {
                    // SAFETY: owned members, freed once.
                    unsafe { obj::ASN1_OBJECT_free(o.type_id) };
                    // SAFETY: owned members, freed once.
                    unsafe { ASN1_TYPE_free(o.value) };
                    // SAFETY: allocated by `ffi::into_raw`.
                    unsafe { ffi::free(d.cast::<OtherName>()) };
                }
            }
            // SAFETY: owned name, allocated by `ffi::into_raw`.
            gen_type::DIRNAME => unsafe { ffi::free(d.cast::<X509Name>()) },
            // SAFETY: owned `EDIPARTYNAME` with null members.
            gen_type::EDIPARTY => unsafe { ffi::free(d.cast::<EdiPartyName>()) },
            // SAFETY: owned object (table object: no effect).
            gen_type::RID => unsafe { obj::ASN1_OBJECT_free(d.cast()) },
            // SAFETY: owned string.
            _ => unsafe { asn1::ASN1_STRING_free(d.cast()) },
        }
        self.d = core::ptr::null_mut();
    }
}

/// `BASIC_CONSTRAINTS`.
#[repr(C)]
pub struct BasicConstraintsC {
    /// `ca` (`ASN1_BOOLEAN`: 0xFF if true, as decoded by OpenSSL).
    ca: c_int,
    /// `pathlen` (null if absent).
    pathlen: *mut AsnString,
}

impl Drop for BasicConstraintsC {
    fn drop(&mut self) {
        // SAFETY: owned integer (or null).
        unsafe { asn1::ASN1_STRING_free(self.pathlen) };
    }
}

/// `ACCESS_DESCRIPTION`.
#[repr(C)]
pub struct AccessDescriptionC {
    /// `method`.
    method: *mut AsnObject,
    /// `location`.
    location: *mut GeneralNameC,
}

impl Drop for AccessDescriptionC {
    fn drop(&mut self) {
        // SAFETY: owned members, freed once.
        unsafe { obj::ASN1_OBJECT_free(self.method) };
        // SAFETY: owned members, freed once.
        unsafe { ffi::free(self.location) };
    }
}

/// `DIST_POINT_NAME`.
#[repr(C)]
pub struct DistPointNameC {
    /// 0: `fullname`, 1: `relativename`.
    kind: c_int,
    /// `GENERAL_NAMES *` (`fullname`); null for a relative name (kept
    /// unexpanded, deviation).
    name: *mut Stack,
    /// `dpname` (null: only computed by OpenSSL's CRL processing).
    dpname: *mut X509Name,
}

impl Drop for DistPointNameC {
    fn drop(&mut self) {
        // SAFETY: owned stack of names (or null).
        unsafe { free_general_names(self.name) };
    }
}

/// `DIST_POINT`.
#[repr(C)]
pub struct DistPointC {
    /// `distpoint`.
    distpoint: *mut DistPointNameC,
    /// `reasons`.
    reasons: *mut AsnString,
    /// `CRLissuer`.
    crl_issuer: *mut Stack,
    /// `dp_reasons` (0, as after `d2i`).
    dp_reasons: c_int,
}

impl Drop for DistPointC {
    fn drop(&mut self) {
        // SAFETY: owned members, freed once.
        unsafe { ffi::free(self.distpoint) };
        // SAFETY: owned members, freed once.
        unsafe { asn1::ASN1_STRING_free(self.reasons) };
        // SAFETY: owned members, freed once.
        unsafe { free_general_names(self.crl_issuer) };
    }
}

/// `AUTHORITY_KEYID` (public structure, `x509v3.h`).
#[repr(C)]
pub struct AuthorityKeyIdC {
    /// `keyid` (`ASN1_OCTET_STRING`, null if absent).
    keyid: *mut AsnString,
    /// `issuer` (`GENERAL_NAMES`, null if absent).
    issuer: *mut Stack,
    /// `serial` (`ASN1_INTEGER`, null if absent).
    serial: *mut AsnString,
}

impl Drop for AuthorityKeyIdC {
    fn drop(&mut self) {
        // SAFETY: owned members (or null), freed once.
        unsafe { asn1::ASN1_STRING_free(self.keyid) };
        // SAFETY: owned members (or null), freed once.
        unsafe { free_general_names(self.issuer) };
        // SAFETY: owned members (or null), freed once.
        unsafe { asn1::ASN1_STRING_free(self.serial) };
    }
}

// ---------------------------------------------------------------------------
// Building
// ---------------------------------------------------------------------------

/// `GENERAL_NAMES` (stack of owned `GENERAL_NAME`); null if a name cannot
/// be built.
fn general_names(names: &[GeneralName<'_>]) -> *mut Stack {
    let st = new_stack();
    // SAFETY: stack just created, exclusively owned here.
    let Some(s) = (unsafe { st.as_mut() }) else {
        return core::ptr::null_mut();
    };
    for g in names {
        match GeneralNameC::new(g) {
            Some(c) => s.push_ptr(ffi::into_raw(c).cast()),
            None => {
                // SAFETY: stack of owned names built above.
                unsafe { free_general_names(st) };
                return core::ptr::null_mut();
            }
        }
    }
    st
}

/// Owned stack of objects built by `f`, freed by `free` on failure.
fn stack_of<T>(
    items: impl Iterator<Item = Option<*mut T>>,
    free: unsafe extern "C" fn(*mut c_void),
) -> *mut Stack {
    let st = new_stack();
    // SAFETY: stack just created, exclusively owned here.
    let Some(s) = (unsafe { st.as_mut() }) else {
        return core::ptr::null_mut();
    };
    for it in items {
        match it {
            Some(p) if !p.is_null() => s.push_ptr(p.cast()),
            _ => {
                // SAFETY: stack of owned objects built above.
                unsafe { OPENSSL_sk_pop_free(st, Some(free)) };
                return core::ptr::null_mut();
            }
        }
    }
    st
}

/// `ASN1_BIT_STRING` of bits `0..9` (`ReasonFlags`), trailing zero bytes
/// dropped as OpenSSL stores them.
fn reason_bits(bits: u16) -> *mut AsnString {
    let mut b = [0u8; 2];
    for i in 0..9u16 {
        if bits & (1 << i) != 0
            && let Some(x) = b.get_mut(usize::from(i / 8))
        {
            *x |= 0x80 >> (i % 8);
        }
    }
    let n = b.iter().rposition(|&x| x != 0).map_or(0, |i| i + 1);
    ffi::into_raw(AsnString::new(
        asn1::V_ASN1_BIT_STRING,
        b.get(..n).unwrap_or_default(),
    ))
}

/// Decodes an extension into its OpenSSL structure (null if not handled or
/// not decodable).
fn decode(e: &X509Ext) -> *mut c_void {
    let v = e.value();
    match e.nid() {
        nid::SAN | nid::IAN | nid::CERT_ISSUER => {
            parse_general_names(v).map_or(core::ptr::null_mut(), |g| general_names(&g).cast())
        }
        nid::BASIC_CONSTRAINTS => BasicConstraints::parse(v).map_or(core::ptr::null_mut(), |bc| {
            let pathlen = bc.path_len.map_or(core::ptr::null_mut(), |n| {
                let b = n.to_be_bytes();
                let skip = b.iter().take_while(|&&x| x == 0).count().min(7);
                let mut c = b.get(skip..).unwrap_or_default().to_vec();
                if c.first().is_some_and(|x| x & 0x80 != 0) {
                    c.insert(0, 0);
                }
                ffi::into_raw(AsnString::integer(&c))
            });
            ffi::into_raw(BasicConstraintsC {
                ca: if bc.ca { 0xFF } else { 0 },
                pathlen,
            })
            .cast()
        }),
        nid::AIA | nid::SIA => {
            AccessDescription::parse_list(v).map_or(core::ptr::null_mut(), |l| {
                stack_of(
                    l.iter().map(|a| {
                        let loc = GeneralNameC::new(&a.location)?;
                        Some(ffi::into_raw(AccessDescriptionC {
                            method: obj::object_for(a.method.as_bytes()),
                            location: ffi::into_raw(loc),
                        }))
                    }),
                    free_access_description,
                )
                .cast()
            })
        }
        nid::CRL_DP | nid::FRESHEST_CRL => DistributionPoint::parse_list(v)
            .map_or(core::ptr::null_mut(), |l| {
                stack_of(l.iter().map(dist_point), free_dist_point).cast()
            }),
        nid::SKID => pki_x509::extension::subject_key_id(v).map_or(core::ptr::null_mut(), |k| {
            ffi::into_raw(AsnString::new(asn1::V_ASN1_OCTET_STRING, k)).cast()
        }),
        nid::KEY_USAGE => {
            let mut r = Reader::new(v);
            match r.read(Tag(0x03)) {
                Ok(t) if r.finish().is_ok() => AsnString::bit_string(t.value)
                    .map_or(core::ptr::null_mut(), |s| ffi::into_raw(s).cast()),
                _ => core::ptr::null_mut(),
            }
        }
        nid::EKU => pki_x509::extension::ext_key_usage(v).map_or(core::ptr::null_mut(), |l| {
            stack_of(
                l.iter().map(|o| Some(obj::object_for(o.as_bytes()))),
                free_object,
            )
            .cast()
        }),
        nid::TLS_FEATURE => {
            pki_x509::extension::tls_features(v).map_or(core::ptr::null_mut(), |l| {
                stack_of(
                    l.iter().map(|c| Some(ffi::into_raw(AsnString::integer(c)))),
                    free_string,
                )
                .cast()
            })
        }
        nid::AKID => AuthorityKeyId::parse(v).map_or(core::ptr::null_mut(), |a| {
            let issuer = match &a.issuer {
                Some(names) => {
                    let st = general_names(names);
                    if st.is_null() {
                        return core::ptr::null_mut();
                    }
                    st
                }
                None => core::ptr::null_mut(),
            };
            ffi::into_raw(AuthorityKeyIdC {
                keyid: a.key_id.map_or(core::ptr::null_mut(), |k| {
                    ffi::into_raw(AsnString::new(asn1::V_ASN1_OCTET_STRING, k))
                }),
                issuer,
                serial: a.serial.map_or(core::ptr::null_mut(), |s| {
                    ffi::into_raw(AsnString::integer(s))
                }),
            })
            .cast()
        }),
        nid::CRL_NUMBER => {
            let mut r = Reader::new(v);
            match r.read(Tag::INTEGER) {
                // Strict INTEGER (minimal, non-empty).
                Ok(t) if r.finish().is_ok() && t.as_integer().is_ok() => {
                    ffi::into_raw(AsnString::integer(t.value)).cast()
                }
                _ => core::ptr::null_mut(),
            }
        }
        _ => core::ptr::null_mut(),
    }
}

/// `DIST_POINT` of a decoded distribution point.
fn dist_point(p: &DistributionPoint<'_>) -> Option<*mut DistPointC> {
    let distpoint = match &p.name {
        Some(DistributionPointName::Full(names)) => {
            let st = general_names(names);
            if st.is_null() {
                return None;
            }
            ffi::into_raw(DistPointNameC {
                kind: 0,
                name: st,
                dpname: core::ptr::null_mut(),
            })
        }
        Some(_) => ffi::into_raw(DistPointNameC {
            kind: 1,
            name: core::ptr::null_mut(),
            dpname: core::ptr::null_mut(),
        }),
        None => core::ptr::null_mut(),
    };
    let crl_issuer = match &p.crl_issuer {
        Some(n) => general_names(n),
        None => core::ptr::null_mut(),
    };
    Some(ffi::into_raw(DistPointC {
        distpoint,
        reasons: p.reasons.map_or(core::ptr::null_mut(), reason_bits),
        crl_issuer,
        dp_reasons: 0,
    }))
}

// ---------------------------------------------------------------------------
// Free callbacks
// ---------------------------------------------------------------------------

/// Frees a `GENERAL_NAME` (stack callback).
///
/// # Safety
///
/// `p`: null or owned `GENERAL_NAME`.
unsafe extern "C" fn free_general_name(p: *mut c_void) {
    // SAFETY: allocated by `ffi::into_raw` and handed over.
    unsafe { ffi::free(p.cast::<GeneralNameC>()) };
}

/// Frees an `ACCESS_DESCRIPTION` (stack callback).
///
/// # Safety
///
/// `p`: null or owned object.
unsafe extern "C" fn free_access_description(p: *mut c_void) {
    // SAFETY: allocated by `ffi::into_raw` and handed over.
    unsafe { ffi::free(p.cast::<AccessDescriptionC>()) };
}

/// Frees a `DIST_POINT` (stack callback).
///
/// # Safety
///
/// `p`: null or owned object.
unsafe extern "C" fn free_dist_point(p: *mut c_void) {
    // SAFETY: allocated by `ffi::into_raw` and handed over.
    unsafe { ffi::free(p.cast::<DistPointC>()) };
}

/// Frees an `ASN1_OBJECT` (stack callback).
///
/// # Safety
///
/// `p`: null or owned object.
unsafe extern "C" fn free_object(p: *mut c_void) {
    // SAFETY: object handed over.
    unsafe { obj::ASN1_OBJECT_free(p.cast()) };
}

/// Frees an `ASN1_STRING` (stack callback).
///
/// # Safety
///
/// `p`: null or owned string.
unsafe extern "C" fn free_string(p: *mut c_void) {
    // SAFETY: string handed over.
    unsafe { asn1::ASN1_STRING_free(p.cast()) };
}

/// Frees an `OPENSSL_malloc` string (stack callback).
///
/// # Safety
///
/// `p`: null or owned buffer.
unsafe extern "C" fn free_cstring(p: *mut c_void) {
    // SAFETY: buffer from `CRYPTO_malloc`, handed over.
    unsafe { crate::mem::CRYPTO_free(p, core::ptr::null(), 0) };
}

/// Frees a `GENERAL_NAMES`.
///
/// # Safety
///
/// `st`: null or owned stack of owned names.
unsafe fn free_general_names(st: *mut Stack) {
    // SAFETY: contract forwarded.
    unsafe { OPENSSL_sk_pop_free(st, Some(free_general_name)) };
}

// ---------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------

/// `X509V3_EXT_d2i`: OpenSSL structure of the extension (see the module
/// documentation), null if not handled or not decodable.
///
/// # Safety
///
/// `ext`: null or valid extension.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509V3_EXT_d2i(ext: *const X509Ext) -> *mut c_void {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) `ext`: null or a live extension (C contract).
        unsafe { ext.as_ref() }.map_or(core::ptr::null_mut(), decode)
    })
}

/// `X509V3_get_d2i`: `*crit` = criticality, -1 (absent) or -2 (several
/// without `idx`); `*idx` = position found (-1 if none), search starting
/// after `*idx`.
///
/// # Safety
///
/// `crit`, `idx`: null or writable.
unsafe fn get_d2i(
    exts: &[Box<X509Ext>],
    nid: c_int,
    crit: *mut c_int,
    idx: *mut c_int,
) -> *mut c_void {
    let start = if idx.is_null() {
        0
    } else {
        // SAFETY: `idx` non-null, readable (contract).
        usize::try_from(unsafe { idx.read_unaligned() }.saturating_add(1)).unwrap_or(0)
    };
    let mut found: Option<(usize, &X509Ext)> = None;
    for (i, e) in exts.iter().enumerate().skip(start) {
        if e.nid() != nid {
            continue;
        }
        if !idx.is_null() {
            found = Some((i, e));
            break;
        }
        if found.is_some() {
            // SAFETY: null or writable (contract).
            unsafe { ffi::set(crit, -2) };
            return core::ptr::null_mut();
        }
        found = Some((i, e));
    }
    match found {
        Some((i, e)) => {
            // SAFETY: null or writable (contract).
            unsafe { ffi::set(idx, c_int::try_from(i).unwrap_or(-1)) };
            // SAFETY: null or writable (contract).
            unsafe { ffi::set(crit, c_int::from(e.critical())) };
            decode(e)
        }
        None => {
            // SAFETY: null or writable (contract).
            unsafe { ffi::set(idx, -1) };
            // SAFETY: null or writable (contract).
            unsafe { ffi::set(crit, -1) };
            core::ptr::null_mut()
        }
    }
}

/// `X509_get_ext_d2i`: `*crit` = criticality, -1 (absent) or -2 (several
/// without `idx`); `*idx` = position found (-1 if none), search starting
/// after `*idx`.
///
/// # Safety
///
/// `x`: null or valid certificate; `crit`, `idx`: null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_get_ext_d2i(
    x: *const X509,
    nid: c_int,
    crit: *mut c_int,
    idx: *mut c_int,
) -> *mut c_void {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) `x`: null or a live certificate (C contract).
        let exts: &[Box<X509Ext>] = unsafe { x509(x) }.map_or(&[], |c| &c.exts);
        // SAFETY: `crit`, `idx` null or writable (contract).
        unsafe { get_d2i(exts, nid, crit, idx) }
    })
}

/// `X509_CRL_get_ext_d2i` (as [`X509_get_ext_d2i`], extensions of the CRL).
///
/// # Safety
///
/// `x`: null or valid CRL; `crit`, `idx`: null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_CRL_get_ext_d2i(
    x: *const X509Crl,
    nid: c_int,
    crit: *mut c_int,
    idx: *mut c_int,
) -> *mut c_void {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) `x`: null or a live CRL (C contract).
        let exts = unsafe { crl(x) }.map_or(&[][..], X509Crl::exts);
        // SAFETY: `crit`, `idx` null or writable (contract).
        unsafe { get_d2i(exts, nid, crit, idx) }
    })
}

/// `AUTHORITY_KEYID_free`.
///
/// # Safety
///
/// `a`: null or owned `AUTHORITY_KEYID` (`X509_get_ext_d2i`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn AUTHORITY_KEYID_free(a: *mut AuthorityKeyIdC) {
    // SAFETY: allocated by `ffi::into_raw` and handed over (contract).
    ffi::guard((), || unsafe { ffi::free(a) });
}

/// `GENERAL_NAME_free`.
///
/// # Safety
///
/// `a`: null or owned `GENERAL_NAME`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn GENERAL_NAME_free(a: *mut GeneralNameC) {
    // SAFETY: contract forwarded.
    ffi::guard((), || unsafe { free_general_name(a.cast()) });
}

/// `GENERAL_NAMES_free`.
///
/// # Safety
///
/// `a`: null or owned `GENERAL_NAMES`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn GENERAL_NAMES_free(a: *mut Stack) {
    // SAFETY: contract forwarded.
    ffi::guard((), || unsafe { free_general_names(a) });
}

/// `AUTHORITY_INFO_ACCESS_free`.
///
/// # Safety
///
/// `a`: null or owned `AUTHORITY_INFO_ACCESS`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn AUTHORITY_INFO_ACCESS_free(a: *mut Stack) {
    // SAFETY: owned stack of owned descriptions (contract).
    ffi::guard((), || unsafe {
        OPENSSL_sk_pop_free(a, Some(free_access_description));
    });
}

/// `CRL_DIST_POINTS_free`.
///
/// # Safety
///
/// `a`: null or owned `CRL_DIST_POINTS`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CRL_DIST_POINTS_free(a: *mut Stack) {
    // SAFETY: owned stack of owned distribution points (contract).
    ffi::guard((), || unsafe {
        OPENSSL_sk_pop_free(a, Some(free_dist_point));
    });
}

/// `BASIC_CONSTRAINTS_free`.
///
/// # Safety
///
/// `a`: null or owned `BASIC_CONSTRAINTS`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BASIC_CONSTRAINTS_free(a: *mut BasicConstraintsC) {
    // SAFETY: allocated by `ffi::into_raw`, handed over (contract).
    ffi::guard((), || unsafe { ffi::free(a) });
}

/// `GENERAL_NAME_print` (`DNS:…`, `IP Address:…`, `DirName:…`…): 1, or 0.
///
/// # Safety
///
/// `out`: live BIO; `gen`: null or valid `GENERAL_NAME` of this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn GENERAL_NAME_print(out: *mut Bio, gen_: *const GeneralNameC) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) `gen_`: null or a live name (C contract).
        let Some(g) = (unsafe { gen_.as_ref() }) else {
            return 0;
        };
        let mut r = Reader::new(&g.der);
        let Ok(parsed) = GeneralName::read(&mut r) else {
            return 0;
        };
        let mut text = Vec::new();
        if display::general_name_print(&mut text, &parsed).is_err() {
            return 0;
        }
        // SAFETY: (a)–(c) `out`: null or a live BIO of this thread.
        unsafe { bio_mut(out) }.map_or(0, |b| c_int::from(b.write_all(&text)))
    })
}

/// `X509V3_EXT_print`: 1 if printed (by the extension's method, or as
/// `<Not Supported>` / `<Parse Error>` with `X509V3_EXT_ERROR_UNKNOWN`), 0
/// otherwise (nothing written). `X509V3_EXT_PARSE_UNKNOWN` and
/// `X509V3_EXT_DUMP_UNKNOWN` (ASN.1 / hex dumps) are not provided: 0.
///
/// # Safety
///
/// `out`: live BIO; `ext`: null or valid extension.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509V3_EXT_print(
    out: *mut Bio,
    ext: *const X509Ext,
    flag: c_ulong,
    indent: c_int,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) `ext`: null or a live extension (C contract).
        let Some(e) = (unsafe { ext.as_ref() }) else {
            return 0;
        };
        let Ok(o) = formats_store::oid::ObjectIdentifier::from_content(e.oid()) else {
            return 0;
        };
        let ind = usize::try_from(indent).unwrap_or(0);
        let mut text = Vec::new();
        let outcome = match display::ext_print(&mut text, o, e.value(), ind) {
            Ok(r) => r,
            Err(_) => ExtPrint::ParseError,
        };
        if outcome != ExtPrint::Printed {
            if flag & EXT_UNKNOWN_MASK != EXT_ERROR_UNKNOWN {
                return 0;
            }
            text.clear();
            text.extend(core::iter::repeat_n(b' ', ind));
            text.extend_from_slice(if outcome == ExtPrint::ParseError {
                b"<Parse Error>"
            } else {
                b"<Not Supported>"
            });
        }
        // SAFETY: (a)–(c) `out`: null or a live BIO of this thread.
        unsafe { bio_mut(out) }.map_or(0, |b| c_int::from(b.write_all(&text)))
    })
}

/// `X509V3_add_standard_extensions`: no effect (the standard extensions
/// are always known), 1.
#[unsafe(no_mangle)]
pub extern "C" fn X509V3_add_standard_extensions() -> c_int {
    ffi::guard(0, || 1)
}

/// `X509_get1_ocsp`: OCSP responder URIs of the `authorityInfoAccess`
/// extension (`STACK_OF(OPENSSL_STRING)`, duplicates dropped), null if
/// there are none.
///
/// # Safety
///
/// `x`: null or valid certificate.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_get1_ocsp(x: *const X509) -> *mut Stack {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) `x`: null or a live certificate (C contract).
        let Some(c) = (unsafe { x509(x) }) else {
            return core::ptr::null_mut();
        };
        let Some(e) = c.exts.iter().find(|e| e.nid() == nid::AIA) else {
            return core::ptr::null_mut();
        };
        let Ok(list) = AccessDescription::parse_list(e.value()) else {
            return core::ptr::null_mut();
        };
        let mut uris: Vec<&str> = Vec::new();
        for a in &list {
            if obj::nid_of_der(a.method.as_bytes()) != nid::AD_OCSP {
                continue;
            }
            if let GeneralName::Uri(u) = a.location
                && !u.is_empty()
                && !uris.contains(&u)
            {
                uris.push(u);
            }
        }
        if uris.is_empty() {
            return core::ptr::null_mut();
        }
        stack_of(
            uris.iter()
                .map(|u| Some(asn1::malloc_copy(u.as_bytes()).cast::<c_char>())),
            free_cstring,
        )
    })
}

/// `X509_email_free`: frees a `STACK_OF(OPENSSL_STRING)` and its strings.
///
/// # Safety
///
/// `sk`: null or owned stack of `OPENSSL_malloc` strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_email_free(sk: *mut Stack) {
    // SAFETY: contract forwarded.
    ffi::guard((), || unsafe {
        OPENSSL_sk_pop_free(sk, Some(free_cstring))
    });
}

/// Number of elements of a stack returned here (tests).
#[cfg(test)]
fn count(st: *mut Stack) -> usize {
    // SAFETY: stack built by this module.
    unsafe { stack(st) }.map_or(0, |s| s.items().len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn general_names_round_trip() {
        // SEQUENCE { dNSName "a.example", iPAddress 127.0.0.1, URI "u" }
        let der = [
            0x30, 0x14, 0x82, 0x09, b'a', b'.', b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x87,
            0x04, 127, 0, 0, 1, 0x86, 0x01, b'u',
        ];
        let names = parse_general_names(&der).unwrap();
        let st = general_names(&names);
        assert_eq!(count(st), 3);
        // SAFETY: stack built above.
        let first = unsafe { stack(st) }.unwrap().items()[0].cast::<GeneralNameC>();
        // SAFETY: element of the stack.
        let g = unsafe { &*first };
        assert_eq!(g.kind, gen_type::DNS);
        assert_eq!(g.der, &der[2..13]);
        // SAFETY: owned stack.
        unsafe { free_general_names(st) };
    }

    #[test]
    fn reason_bits_trimmed() {
        let s = reason_bits(1 << 1);
        // SAFETY: string just built.
        assert_eq!(unsafe { asn1::string(s) }.unwrap().bytes(), &[0x40]);
        // SAFETY: owned.
        unsafe { asn1::ASN1_STRING_free(s) };
    }
}
