//! OCSP request building and response creation (v1 targets, worker 4: the
//! OCSP checks and stapling of nginx and mod_ssl): `OCSP_REQUEST_new` /
//! `_free`, `OCSP_request_add0_id`, `OCSP_request_add1_nonce`,
//! `OCSP_REQUEST_add_ext`, `i2d_OCSP_REQUEST`, `OCSP_CERTID_dup`,
//! `d2i_OCSP_CERTID` / `i2d_OCSP_CERTID`,
//! `OCSP_id_get0_info`, `OCSP_check_nonce`, `OCSP_RESPONSE_new`,
//! `OCSP_response_create`.
//!
//! Encoding is `pki_x509::ocsp`'s (`RequestBuilder`, `response_create`); no
//! network transport (CLAUDE.md §0.4). The `CertID` digest is the one of
//! the identifiers added (`OCSP_cert_to_id`: SHA-1 by default, the only
//! form responders are required to recognise, decisions.md §1.11 case 3;
//! `EVP_sha256()` and up on request).

use core::ffi::{c_int, c_long, c_uchar};

use formats_store::der::Reader;
use pki_x509::ocsp::{CertId, OwnedExtension, Request, RequestBuilder, check_nonce};

use crate::asn1::AsnString;
use crate::ffi;
use crate::obj::AsnObject;
use crate::ocsp::{OcspBasic, OcspCertId, OcspResp, basic, certid, resp_from_der};
use crate::x509::X509Ext;

/// `OCSP_DEFAULT_NONCE_LENGTH`.
const DEFAULT_NONCE_LEN: usize = 16;
/// Largest nonce accepted (anti-DoS bound; RFC 8954: 1 to 32 bytes).
const MAX_NONCE_LEN: usize = 1024;
/// DER content of `id-pkix-ocsp-nonce`.
const NONCE_OID: [u8; 9] = [0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x02];

/// `OCSP_ONEREQ`: one certificate identifier (owned).
pub struct OcspOneReq {
    /// Identifier handed over by `OCSP_request_add0_id`.
    id: *mut OcspCertId,
}

impl Drop for OcspOneReq {
    fn drop(&mut self) {
        // SAFETY: identifier owned since `OCSP_request_add0_id`.
        unsafe { ffi::free(self.id) };
    }
}

/// `OCSP_REQUEST` (unsigned).
#[derive(Default)]
pub struct OcspReq {
    /// Requests (boxed: `OCSP_request_add0_id` returns pointers).
    #[allow(clippy::vec_box)]
    ones: Vec<Box<OcspOneReq>>,
    /// `requestExtensions`, in order.
    exts: Vec<OwnedExtension>,
}

impl OcspReq {
    /// DER encoding.
    fn encode(&self) -> Option<Vec<u8>> {
        let ids = self
            .ones
            .iter()
            // SAFETY: identifiers owned by the request.
            .map(|o| unsafe { certid(o.id) }.map(|c| c.id.clone()))
            .collect::<Option<Vec<_>>>()?;
        let b = RequestBuilder { ids, nonce: None };
        b.build_with_extensions(&self.exts)
            .ok()
            .map(|r| r.der().to_vec())
    }
}

/// `OCSP_REQUEST *` → `&mut OcspReq`.
///
/// # Safety
///
/// `p`: null or live request, exclusive for `'a`.
unsafe fn req_mut<'a>(p: *mut OcspReq) -> Option<&'a mut OcspReq> {
    // SAFETY: (a) null tested, aligned by its `Box`; (b) whole object;
    // (c) exclusive borrow (the C API forbids concurrent use).
    unsafe { ffi::handle_mut(p) }
}

/// `OCSP_REQUEST_new`.
#[unsafe(no_mangle)]
pub extern "C" fn OCSP_REQUEST_new() -> *mut OcspReq {
    ffi::guard(core::ptr::null_mut(), || ffi::into_raw(OcspReq::default()))
}

/// `OCSP_REQUEST_free`.
///
/// # Safety
///
/// `a`: null or owned request.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OCSP_REQUEST_free(a: *mut OcspReq) {
    // SAFETY: allocated by `ffi::into_raw`, handed over (contract).
    ffi::guard((), || unsafe { ffi::free(a) });
}

/// `OCSP_request_add0_id`: `cid` is taken over by the request.
///
/// # Safety
///
/// `req`: valid request; `cid`: identifier handed over.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OCSP_request_add0_id(
    req: *mut OcspReq,
    cid: *mut OcspCertId,
) -> *mut OcspOneReq {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) `req`: null or a live request (C contract).
        let Some(r) = (unsafe { req_mut(req) }) else {
            return core::ptr::null_mut();
        };
        if cid.is_null() {
            return core::ptr::null_mut();
        }
        let mut one = Box::new(OcspOneReq { id: cid });
        let p = core::ptr::from_mut::<OcspOneReq>(&mut one);
        r.ones.push(one);
        p
    })
}

/// `OCSP_request_add1_nonce`: nonce `val` (`len` bytes; `len` ≤ 0: 16), or
/// random if `val` is null; an existing nonce is replaced.
///
/// # Safety
///
/// `req`: valid request; `val`: null or `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OCSP_request_add1_nonce(
    req: *mut OcspReq,
    val: *mut c_uchar,
    len: c_int,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) `req`: null or a live request (C contract).
        let Some(r) = (unsafe { req_mut(req) }) else {
            return 0;
        };
        let n = usize::try_from(len)
            .ok()
            .filter(|&n| n > 0)
            .unwrap_or(DEFAULT_NONCE_LEN);
        if n > MAX_NONCE_LEN {
            return 0;
        }
        let nonce = if val.is_null() {
            let mut b = vec![0u8; n];
            if crypto_core::rand::bytes(&mut b).is_err() {
                return 0;
            }
            b
        } else {
            // SAFETY: `val` readable over `n` bytes (contract).
            match unsafe { ffi::bytes(val, n) } {
                Some(b) => b.to_vec(),
                None => return 0,
            }
        };
        let Ok(e) = OwnedExtension::nonce(&nonce) else {
            return 0;
        };
        // `X509V3_ADD_REPLACE`: an existing nonce is replaced in place.
        match r.exts.iter_mut().find(|x| x.oid == NONCE_OID) {
            Some(old) => *old = e,
            None => r.exts.push(e),
        }
        1
    })
}

/// `OCSP_REQUEST_add_ext`: copy of `ex` inserted at `loc` (-1 or out of
/// range: at the end).
///
/// # Safety
///
/// `req`: valid request; `ex`: valid extension.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OCSP_REQUEST_add_ext(
    req: *mut OcspReq,
    ex: *mut X509Ext,
    loc: c_int,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) live objects of this library (C contract).
        let (Some(r), Some(e)) = (unsafe { req_mut(req) }, unsafe { ex.as_ref() }) else {
            return 0;
        };
        let owned = OwnedExtension {
            oid: e.oid().to_vec(),
            critical: e.critical(),
            value: e.value().to_vec(),
        };
        let at = usize::try_from(loc)
            .ok()
            .filter(|&i| i <= r.exts.len())
            .unwrap_or(r.exts.len());
        r.exts.insert(at, owned);
        1
    })
}

/// `i2d_OCSP_REQUEST`.
///
/// # Safety
///
/// `a`: null or valid request; `pp`: `i2d` conventions.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn i2d_OCSP_REQUEST(a: *const OcspReq, pp: *mut *mut c_uchar) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: (a)–(c) `a`: null or a live request, read only.
        let Some(der) = (unsafe { a.as_ref() }).and_then(OcspReq::encode) else {
            return -1;
        };
        // SAFETY: `pp` follows the `i2d` conventions (C contract).
        unsafe { crate::pem::emit_der(&der, pp) }
    })
}

/// `free` callback of `d2i_output`.
///
/// # Safety
///
/// `p`: null or an owned identifier, not used afterwards.
unsafe fn free_certid(p: *mut OcspCertId) {
    // SAFETY: (a)–(c) `p`: null or allocated by `ffi::into_raw` and handed
    // over (C contract).
    unsafe { ffi::free(p) };
}

/// `d2i_OCSP_CERTID`.
///
/// # Safety
///
/// `a`: null or writable (`*a` null or identifier handed over); `pp`: buffer
/// readable over `length` bytes, advanced.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn d2i_OCSP_CERTID(
    a: *mut *mut OcspCertId,
    pp: *mut *const c_uchar,
    length: c_long,
) -> *mut OcspCertId {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) `pp` readable over `length` bytes (C contract),
        // checked by `d2i_input`.
        let Some(data) = (unsafe { crate::x509::d2i_input(pp, length) }) else {
            return core::ptr::null_mut();
        };
        let mut r = Reader::new(data);
        let Ok(id) = CertId::read(&mut r) else {
            crate::x509::asn1_error(c"OCSP_CERTID");
            return core::ptr::null_mut();
        };
        let used = data.len().saturating_sub(r.remaining().len());
        let obj = ffi::into_raw(OcspCertId::new(id));
        // SAFETY: (a)–(c) `a`, `pp`: contract of this function; `used` is
        // within the buffer.
        unsafe { crate::x509::d2i_output(a, pp, obj, used, free_certid) };
        obj
    })
}

/// `i2d_OCSP_CERTID` (`i2d` conventions; -1 on failure).
///
/// # Safety
///
/// `a`: null or valid identifier; `pp`: null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn i2d_OCSP_CERTID(a: *const OcspCertId, pp: *mut *mut c_uchar) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: (a)–(c) `a`: null or a live identifier, read only.
        let Some(c) = (unsafe { certid(a) }) else {
            // As OpenSSL's template encoder for a null value.
            return 0;
        };
        let Ok(der) = c.id.to_der() else {
            return -1;
        };
        // SAFETY: `pp` follows the `i2d` conventions (C contract).
        unsafe { crate::pem::emit_der(&der, pp) }
    })
}

/// `OCSP_CERTID_dup`.
///
/// # Safety
///
/// `id`: null or valid identifier.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OCSP_CERTID_dup(id: *const OcspCertId) -> *mut OcspCertId {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) `id`: null or a live identifier (C contract).
        unsafe { certid(id) }.map_or(core::ptr::null_mut(), |c| {
            ffi::into_raw(OcspCertId::new(c.id.clone()))
        })
    })
}

/// `OCSP_id_get0_info`: pointers into the identifier (each output
/// optional).
///
/// # Safety
///
/// Outputs: null or writable; `cid`: valid identifier.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OCSP_id_get0_info(
    pi_name_hash: *mut *mut AsnString,
    pmd: *mut *mut AsnObject,
    pi_key_hash: *mut *mut AsnString,
    pserial: *mut *mut AsnString,
    cid: *mut OcspCertId,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) `cid`: null or a live identifier (C contract).
        let Some(c) = (unsafe { certid(cid) }) else {
            return 0;
        };
        // SAFETY: outputs null or writable (contract).
        unsafe { ffi::set(pi_name_hash, core::ptr::from_ref(&c.name_hash).cast_mut()) };
        // SAFETY: outputs null or writable (contract).
        unsafe { ffi::set(pmd, c.md) };
        // SAFETY: outputs null or writable (contract).
        unsafe { ffi::set(pi_key_hash, core::ptr::from_ref(&c.key_hash).cast_mut()) };
        // SAFETY: outputs null or writable (contract).
        unsafe { ffi::set(pserial, core::ptr::from_ref(&c.serial).cast_mut()) };
        1
    })
}

/// `OCSP_check_nonce`: 1 equal, 2 none, 3 only in the response, -1 only in
/// the request, 0 different.
///
/// # Safety
///
/// `req`: valid request; `bs`: valid basic response.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OCSP_check_nonce(req: *mut OcspReq, bs: *mut OcspBasic) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) live objects of this library (C contract).
        let (Some(r), Some(b)) = (unsafe { req.as_ref() }, unsafe { basic(bs) }) else {
            return 0;
        };
        let Some(der) = r.encode() else { return 0 };
        let Ok(rq) = Request::parse(&der) else {
            return 0;
        };
        let Ok(resp) = pki_x509::ocsp::Response::parse(&b.der) else {
            return 0;
        };
        resp.basic.as_ref().map_or(0, |bp| check_nonce(&rq, bp))
    })
}

/// `OCSP_RESPONSE_new`: empty response (no status: `OCSP_response_status`
/// gives -1, as OpenSSL's; no `responseBytes`).
#[unsafe(no_mangle)]
pub extern "C" fn OCSP_RESPONSE_new() -> *mut OcspResp {
    ffi::guard(core::ptr::null_mut(), || {
        ffi::into_raw(OcspResp {
            der: Vec::new(),
            status: -1,
            basic: false,
            has_bytes: false,
        })
    })
}

/// `OCSP_response_create`: response with `status` and the basic response
/// `bs` (if not null).
///
/// # Safety
///
/// `bs`: null or valid basic response.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OCSP_response_create(status: c_int, bs: *mut OcspBasic) -> *mut OcspResp {
    ffi::guard(core::ptr::null_mut(), || {
        let Some(st) = u8::try_from(status).ok().filter(|s| *s < 0x80) else {
            return core::ptr::null_mut();
        };
        // SAFETY: (a)–(c) `bs`: null or a live basic response.
        let from = unsafe { basic(bs) }.map(|b| b.der.as_slice());
        match pki_x509::ocsp::response_create(st, from) {
            Ok(r) => resp_from_der(r.der()),
            Err(_) => core::ptr::null_mut(),
        }
    })
}
