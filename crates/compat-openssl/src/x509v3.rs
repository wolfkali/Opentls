//! X.509 v3 extensions described by text (batch 8a): `X509V3_CTX`,
//! `X509V3_set_ctx`, `X509V3_set_issuer_pkey`, `X509V3_EXT_nconf`,
//! `X509V3_EXT_nconf_nid`, `X509V3_EXT_conf`, `X509V3_EXT_conf_nid`.
//!
//! Translation to `pki_x509::v3conf` (same bytes as OpenSSL, error
//! causes detailed by `v3conf::diagnose`). As in OpenSSL without a
//! configuration database, `certificatePolicies` (`r2i` method) is
//! refused with `no config database`.
//!
//! Intended deviations:
//! - configuration databases (`CONF`, `@section`) are removed
//!   (decisions.md §1.12): the `conf` argument is ignored and a section is
//!   refused;
//! - `ASN1:` (generic value described for `asn1gen`, removed) is refused
//!   with an explicit text;
//! - `subjectKeyIdentifier = hash` follows RFC 7093 (truncated SHA-256), not
//!   OpenSSL's SHA-1 (§1.11); `hash:sha1` gives back OpenSSL's bytes;
//! - extensions that OpenSSL can describe but OpenTLS does not provide
//!   (`tlsfeature`, `sbgp-*`, `proxyCertInfo`…) are refused with an
//!   explicit text.

use core::ffi::{CStr, c_char, c_int, c_void};

use pki_x509::v3conf::{self, IssuerView, V3Context, V3Fault};

use crate::err::{lib, raise, reason};
use crate::ffi;
use crate::obj;
use crate::pkey::{EvpPkey, pkey_ref};
use crate::x509::{X509, X509Ext, x509};

/// `X509V3_CTX_TEST`.
const X509V3_CTX_TEST: c_int = 0x1;

/// Raisons `X509V3_R_*`.
mod r {
    use core::ffi::c_int;
    /// `X509V3_R_EXTENSION_SETTING_NOT_SUPPORTED`.
    pub(super) const EXTENSION_SETTING_NOT_SUPPORTED: c_int = 103;
    /// `X509V3_R_INVALID_BOOLEAN_STRING`.
    pub(super) const INVALID_BOOLEAN_STRING: c_int = 104;
    /// `X509V3_R_INVALID_EXTENSION_STRING`.
    pub(super) const INVALID_EXTENSION_STRING: c_int = 105;
    /// `X509V3_R_INVALID_NAME`.
    pub(super) const INVALID_NAME: c_int = 106;
    /// `X509V3_R_INVALID_OBJECT_IDENTIFIER`.
    pub(super) const INVALID_OBJECT_IDENTIFIER: c_int = 110;
    /// `X509V3_R_UNKNOWN_BIT_STRING_ARGUMENT`.
    pub(super) const UNKNOWN_BIT_STRING_ARGUMENT: c_int = 111;
    /// `X509V3_R_EXTENSION_VALUE_ERROR`.
    pub(super) const EXTENSION_VALUE_ERROR: c_int = 116;
    /// `X509V3_R_UNSUPPORTED_OPTION`.
    pub(super) const UNSUPPORTED_OPTION: c_int = 117;
    /// `X509V3_R_BAD_IP_ADDRESS`.
    pub(super) const BAD_IP_ADDRESS: c_int = 118;
    /// `X509V3_R_BAD_OBJECT`.
    pub(super) const BAD_OBJECT: c_int = 119;
    /// `X509V3_R_MISSING_VALUE`.
    pub(super) const MISSING_VALUE: c_int = 124;
    /// `X509V3_R_ERROR_IN_EXTENSION`.
    pub(super) const ERROR_IN_EXTENSION: c_int = 128;
    /// `X509V3_R_UNKNOWN_EXTENSION`.
    pub(super) const UNKNOWN_EXTENSION: c_int = 129;
    /// `X509V3_R_UNKNOWN_EXTENSION_NAME`.
    pub(super) const UNKNOWN_EXTENSION_NAME: c_int = 130;
    /// `X509V3_R_NO_CONFIG_DATABASE`.
    pub(super) const NO_CONFIG_DATABASE: c_int = 136;
}

/// `X509V3_CTX` (`struct v3_ext_ctx` of `x509v3.h`, allocated by the
/// caller).
#[repr(C)]
pub struct V3Ctx {
    /// `X509V3_CTX_TEST`, `X509V3_CTX_REPLACE`.
    flags: c_int,
    /// Issuer certificate.
    issuer_cert: *mut X509,
    /// Certificate under construction.
    subject_cert: *mut X509,
    /// Request under construction (`X509_REQ`).
    subject_req: *mut c_void,
    /// CRL under construction.
    crl: *mut c_void,
    /// Configuration database methods.
    db_meth: *mut c_void,
    /// Configuration database.
    db: *mut c_void,
    /// Issuer's key (`X509V3_set_issuer_pkey`).
    issuer_pkey: *mut EvpPkey,
}

/// `X509V3_set_ctx` (no configuration database).
///
/// # Safety
///
/// `ctx`: null or writable `X509V3_CTX`; certificates and request: null
/// or valid as long as the context is in use.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509V3_set_ctx(
    ctx: *mut V3Ctx,
    issuer: *mut X509,
    subj: *mut X509,
    req: *mut c_void,
    crl: *mut c_void,
    flags: c_int,
) {
    ffi::guard((), || {
        if ctx.is_null() {
            raise!(
                lib::X509V3,
                reason::PASSED_NULL_PARAMETER,
                c"X509V3_set_ctx"
            );
            return;
        }
        let v = V3Ctx {
            flags,
            issuer_cert: issuer,
            subject_cert: subj,
            subject_req: req,
            crl,
            db_meth: core::ptr::null_mut(),
            db: core::ptr::null_mut(),
            issuer_pkey: core::ptr::null_mut(),
        };
        // SAFETY: `ctx` non-null, writable (contract); `V3Ctx` has the
        // layout of `struct v3_ext_ctx`.
        unsafe { ctx.write_unaligned(v) };
    });
}

/// `X509V3_set_issuer_pkey`.
///
/// # Safety
///
/// `ctx`: null or valid context; `pkey`: null or valid key as long as the
/// context is in use.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509V3_set_issuer_pkey(ctx: *mut V3Ctx, pkey: *mut EvpPkey) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(c) = (unsafe { ffi::handle_mut(ctx) }) else {
            raise!(
                lib::X509V3,
                reason::PASSED_NULL_PARAMETER,
                c"X509V3_set_issuer_pkey"
            );
            return 0;
        };
        c.issuer_pkey = pkey;
        1
    })
}

/// Extension value (`OCTET STRING`) with NID `nid` of a certificate.
fn ext_value(c: &X509, nid: c_int) -> Option<Vec<u8>> {
    c.exts
        .iter()
        .find(|e| e.nid() == nid)
        .map(|e| e.value().to_vec())
}

/// `pki-x509` context from a caller's `X509V3_CTX`.
///
/// # Safety
///
/// `ctx`: null or context whose pointers are null or valid.
unsafe fn context(ctx: *const V3Ctx) -> V3Context {
    // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
    // this library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    let Some(c) = (unsafe { ctx.as_ref() }) else {
        return V3Context::default();
    };
    // SAFETY: null or valid certificate (contract).
    let issuer = unsafe { x509(c.issuer_cert) };
    // SAFETY: (a) `c.subject_cert`: null (gives `None`) or a live object handed
    // out by this library (C contract), aligned by its `Box`; (b) valid for the
    // whole object; (c) shared borrow, no write to it during the call.
    let subject = unsafe { x509(c.subject_cert) };
    // SAFETY: null or valid key (contract).
    let issuer_pkey_spki = unsafe { pkey_ref(c.issuer_pkey) }
        .and_then(EvpPkey::store_public)
        .and_then(|k| k.to_der().ok());
    // Request under construction (`subject_req`) if no subject certificate.
    // SAFETY: null or valid request (contract).
    let from_req = unsafe { crate::x509_req::subject_of(c.subject_req) };
    let (subject_name, subject_spki) = match (subject, from_req) {
        (Some(s), _) => (
            Some(s.subject.der().to_vec()),
            Some(s.spki.clone()).filter(|k| !k.is_empty()),
        ),
        (None, Some((n, k))) => (Some(n), Some(k).filter(|k| !k.is_empty())),
        (None, None) => (None, None),
    };
    V3Context {
        issuer: issuer.map(|i| IssuerView {
            issuer_name: i.issuer.der().to_vec(),
            serial: i.serial.integer_content().unwrap_or_default(),
            skid_ext: ext_value(i, 82),
            san_ext: ext_value(i, 85),
        }),
        subject_name,
        subject_spki,
        same_issuer: !c.issuer_cert.is_null() && c.issuer_cert == c.subject_cert,
        issuer_pkey_spki,
        test: c.flags & X509V3_CTX_TEST != 0,
    }
}

/// Extensions described by `pki_x509::v3conf`.
const SUPPORTED: [&str; 30] = [
    "basicConstraints",
    "keyUsage",
    "nsCertType",
    "extendedKeyUsage",
    "subjectKeyIdentifier",
    "authorityKeyIdentifier",
    "subjectAltName",
    "issuerAltName",
    "certificateIssuer",
    "crlDistributionPoints",
    "freshestCRL",
    "issuingDistributionPoint",
    "authorityInfoAccess",
    "subjectInfoAccess",
    "certificatePolicies",
    "policyConstraints",
    "policyMappings",
    "inhibitAnyPolicy",
    "crlNumber",
    "deltaCRL",
    "nameConstraints",
    "nsComment",
    "nsBaseUrl",
    "nsRevocationUrl",
    "nsCaRevocationUrl",
    "nsRenewalUrl",
    "nsCaPolicyUrl",
    "nsSslServerName",
    "noCheck",
    "subjectDirectoryAttributes",
];

/// Does the OID (DER content) belong to an extension arc (X.509,
/// PKIX, Netscape, OCSP, Certificate Transparency)?
fn is_extension_arc(der: &[u8]) -> bool {
    const ARCS: [&[u8]; 5] = [
        &[0x55, 0x1D],
        &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01],
        &[0x60, 0x86, 0x48, 0x01, 0x86, 0xF8, 0x42, 0x01],
        &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01],
        &[0x2B, 0x06, 0x01, 0x04, 0x01, 0xD6, 0x79, 0x02, 0x04],
    ];
    ARCS.iter().any(|a| der.starts_with(a))
}

/// Detailed error for a refused value (`X509V3_R_*` reasons).
fn raise_fault(name: &str, value: &str) {
    const FUNC: &CStr = c"do_ext_nconf";
    match v3conf::diagnose(name, value) {
        Some(V3Fault::InvalidBooleanString { name, value }) => raise!(
            lib::X509V3,
            r::INVALID_BOOLEAN_STRING,
            FUNC,
            &format!("name={name}, value={}", value.unwrap_or_default())
        ),
        Some(V3Fault::InvalidName { name, value }) => raise!(
            lib::X509V3,
            r::INVALID_NAME,
            FUNC,
            &format!("name={name}, value={}", value.unwrap_or_default())
        ),
        Some(V3Fault::UnknownBitStringArgument(a)) => {
            raise!(lib::X509V3, r::UNKNOWN_BIT_STRING_ARGUMENT, FUNC, &a);
        }
        Some(V3Fault::InvalidObjectIdentifier(o)) => {
            raise!(lib::X509V3, r::INVALID_OBJECT_IDENTIFIER, FUNC, &o);
        }
        Some(V3Fault::UnsupportedOption(o)) => raise!(
            lib::X509V3,
            r::UNSUPPORTED_OPTION,
            FUNC,
            &format!("name={o}")
        ),
        Some(V3Fault::MissingValue) => raise!(lib::X509V3, r::MISSING_VALUE, FUNC),
        Some(V3Fault::BadIpAddress(v)) => {
            raise!(lib::X509V3, r::BAD_IP_ADDRESS, FUNC, &format!("value={v}"))
        }
        Some(V3Fault::BadObject(v)) => {
            raise!(lib::X509V3, r::BAD_OBJECT, FUNC, &format!("value={v}"))
        }
        Some(V3Fault::InvalidExtensionString { name, section }) => raise!(
            lib::X509V3,
            r::INVALID_EXTENSION_STRING,
            FUNC,
            &format!("name={name},section={section}")
        ),
        _ => raise!(
            lib::X509V3,
            r::EXTENSION_VALUE_ERROR,
            FUNC,
            &format!("name={name}, value={value}")
        ),
    }
}

/// `v3_check_critical`: leading `critical,` (blanks skipped after it).
fn strip_critical(value: &str) -> (bool, &str) {
    match value.strip_prefix("critical,") {
        Some(r) => (
            true,
            r.trim_start_matches([' ', '\t', '\n', '\r', '\x0B', '\x0C']),
        ),
        None => (false, value),
    }
}

/// `do_ext_nconf` / `v3_generic_extension`: extension `name = value`,
/// `name` being OpenSSL's short name (`nid`: its NID, 0 if unknown).
///
/// # Safety
///
/// `ctx`: see [`context`].
unsafe fn build(ctx: *const V3Ctx, name: &str, nid: c_int, value: &str) -> Option<X509Ext> {
    const FUNC: &CStr = c"do_ext_nconf";
    let (_, rest) = strip_critical(value);
    if rest.starts_with("ASN1:") {
        raise!(
            lib::X509V3,
            r::EXTENSION_SETTING_NOT_SUPPORTED,
            FUNC,
            &format!(
                "name={name}: ASN1: generic extension values (asn1gen) are not provided by OpenTLS; use DER:<hex>"
            )
        );
        return None;
    }
    let generic = rest.starts_with("DER:");
    if !generic {
        if nid == 0 {
            raise!(lib::X509V3, r::UNKNOWN_EXTENSION_NAME, FUNC);
            return None;
        }
        if !SUPPORTED.contains(&name) {
            let o = obj::OBJ_nid2obj(nid);
            // SAFETY: table object or null.
            let arc = unsafe { obj::der_of(o) }.is_some_and(|d| is_extension_arc(&d));
            if arc {
                raise!(
                    lib::X509V3,
                    r::EXTENSION_SETTING_NOT_SUPPORTED,
                    FUNC,
                    &format!("name={name} is not provided by OpenTLS")
                );
            } else {
                raise!(lib::X509V3, r::UNKNOWN_EXTENSION, FUNC);
            }
            return None;
        }
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let db = unsafe { ctx.as_ref() }.is_some_and(|c| !c.db.is_null() && !c.db_meth.is_null());
        if name == "certificatePolicies" && !db {
            raise!(lib::X509V3, r::NO_CONFIG_DATABASE, FUNC);
            return None;
        }
        if rest.starts_with('@') {
            raise!(
                lib::X509V3,
                r::INVALID_EXTENSION_STRING,
                FUNC,
                &format!("name={name},section={rest}")
            );
            return None;
        }
    }
    // SAFETY: (a)–(c) the pointer arguments come unchanged from this function's
    // caller: its `# Safety` contract (pointers null or valid for their
    // lengths, exclusive access for the call) covers that of `context`.
    let v3 = unsafe { context(ctx) };
    match v3conf::build_extension(name, value, &v3) {
        Ok(Some(e)) => Some(X509Ext::new(&e.oid, e.critical, &e.value)),
        Ok(None) => {
            // `= none`: empty extension, discarded when added.
            let (crit, _) = strip_critical(value);
            let o = obj::OBJ_nid2obj(nid);
            // SAFETY: table object or null.
            let oid = unsafe { obj::der_of(o) }.unwrap_or_default();
            let empty: &[u8] = if name == "subjectKeyIdentifier" {
                &[0x04, 0x00]
            } else {
                &[0x30, 0x00]
            };
            Some(X509Ext::new(&oid, crit, empty))
        }
        Err(_) => {
            raise_fault(name, rest);
            None
        }
    }
}

/// Bounded C name as text.
///
/// # Safety
///
/// `p`: null or C string.
unsafe fn text<'a>(p: *const c_char) -> Option<&'a str> {
    // SAFETY: (a)–(b) `p`: null (refused) or a NUL-terminated C string (C
    // contract), read at most up to the `ffi` bound; (c) read only during the
    // call.
    unsafe { ffi::cstr_utf8(p) }
}

/// `X509V3_EXT_nconf_nid` (`conf` ignored).
///
/// # Safety
///
/// `ctx`: null or valid context; `value`: C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509V3_EXT_nconf_nid(
    _conf: *mut c_void,
    ctx: *mut V3Ctx,
    ext_nid: c_int,
    value: *const c_char,
) -> *mut X509Ext {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `text`.
        let Some(v) = (unsafe { text(value) }) else {
            return core::ptr::null_mut();
        };
        let sn = obj::OBJ_nid2sn(ext_nid);
        let name = if sn.is_null() {
            err_clear_last();
            String::new()
        } else {
            // SAFETY: table name (static).
            unsafe { CStr::from_ptr(sn) }.to_string_lossy().into_owned()
        };
        let nid = if sn.is_null() { 0 } else { ext_nid };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `build`.
        unsafe { build(ctx, &name, nid, v) }.map_or(core::ptr::null_mut(), ffi::into_raw)
    })
}

/// Removes the `unknown nid` error raised by `OBJ_nid2sn` (OpenSSL does not
/// raise it here).
fn err_clear_last() {
    crate::err::ERR_pop();
}

/// `X509V3_EXT_nconf` (`conf` ignored): additional error
/// `error in extension` on failure.
///
/// # Safety
///
/// `ctx`: null or valid context; `name`, `value`: C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509V3_EXT_nconf(
    _conf: *mut c_void,
    ctx: *mut V3Ctx,
    name: *const c_char,
    value: *const c_char,
) -> *mut X509Ext {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `text`, `text`.
        let (Some(n), Some(v)) = (unsafe { text(name) }, unsafe { text(value) }) else {
            return core::ptr::null_mut();
        };
        // SAFETY: C string (contract).
        let nid = unsafe { obj::OBJ_sn2nid(name) };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `build`.
        match unsafe { build(ctx, n, nid, v) } {
            Some(e) => ffi::into_raw(e),
            None => {
                let (_, rest) = strip_critical(v);
                raise!(
                    lib::X509V3,
                    r::ERROR_IN_EXTENSION,
                    c"X509V3_EXT_nconf_int",
                    &format!("name={n}, value={rest}")
                );
                core::ptr::null_mut()
            }
        }
    })
}

/// `X509V3_EXT_conf_nid` (`LHASH` database ignored).
///
/// # Safety
///
/// See [`X509V3_EXT_nconf_nid`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509V3_EXT_conf_nid(
    conf: *mut c_void,
    ctx: *mut V3Ctx,
    ext_nid: c_int,
    value: *const c_char,
) -> *mut X509Ext {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `X509V3_EXT_nconf_nid`.
        unsafe { X509V3_EXT_nconf_nid(conf, ctx, ext_nid, value) }
    })
}

/// `X509V3_EXT_conf` (`LHASH` database ignored).
///
/// # Safety
///
/// See [`X509V3_EXT_nconf`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509V3_EXT_conf(
    conf: *mut c_void,
    ctx: *mut V3Ctx,
    name: *const c_char,
    value: *const c_char,
) -> *mut X509Ext {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `X509V3_EXT_nconf`.
        unsafe { X509V3_EXT_nconf(conf, ctx, name, value) }
    })
}
