//! Store objects and lookups (v1 targets, worker 4): `X509_OBJECT_*`,
//! `X509_STORE_get1_objects`, `X509_STORE_add_lookup`, `X509_LOOKUP_file`,
//! `X509_LOOKUP_hash_dir`, `X509_LOOKUP_ctrl`, `X509_load_crl_file`,
//! `X509_STORE_CTX_get1_issuer`, `X509_STORE_CTX_get0_current_issuer`,
//! `X509_get_default_cert_*`, `X509_VERIFY_PARAM_get_hostflags` /
//! `_set1_ip`.
//!
//! Lookups feed the `pki-x509` trust store of their `X509_STORE` (files are
//! loaded at once, hashed directories are searched on demand, like
//! OpenSSL's `by_file` / `by_dir`). Default locations are those of the
//! Fedora OpenSSL build (`/etc/pki/tls/cert.pem`, `/etc/pki/tls/certs`),
//! overridden by `SSL_CERT_FILE` / `SSL_CERT_DIR`.

use core::ffi::{c_char, c_int, c_long, c_uchar, c_uint, c_void};
use std::path::Path;

use crate::crl::{X509_CRL_free, X509Crl};
use crate::err::raise;
use crate::ffi;
use crate::stack::{Stack, new_stack, stack};
use crate::x509::{X509, X509_free, X509Name, from_pki, x509};
use crate::x509_vfy::{Param, Store, StoreCtx, param, store, with_store_changed};

/// `ERR_LIB_X509`.
const LIB_X509: c_int = 11;
/// `X509_R_LOADING_DEFAULTS`.
const X509_R_LOADING_DEFAULTS: c_int = 103;
/// `X509_R_NO_CRL_FOUND`.
const X509_R_NO_CRL_FOUND: c_int = 136;
/// `X509_R_BAD_X509_FILETYPE`.
const X509_R_BAD_X509_FILETYPE: c_int = 100;
/// `ERR_R_SYS_LIB`.
const ERR_R_SYS_LIB: c_int = 2 | 0x80000;
/// `ERR_R_ASN1_LIB`.
const ERR_R_ASN1_LIB: c_int = 13 | 0x80000;
/// `X509_FILETYPE_PEM`.
const FILETYPE_PEM: c_long = 1;
/// `X509_FILETYPE_ASN1`.
const FILETYPE_ASN1: c_long = 2;
/// `X509_FILETYPE_DEFAULT`.
const FILETYPE_DEFAULT: c_long = 3;
/// `X509_L_FILE_LOAD`.
const L_FILE_LOAD: c_int = 1;
/// `X509_L_ADD_DIR`.
const L_ADD_DIR: c_int = 2;
/// `X509_LU_X509`.
const LU_X509: c_int = 1;
/// `X509_LU_CRL`.
const LU_CRL: c_int = 2;

/// Default trust file (Fedora OpenSSL build).
const DEFAULT_CERT_FILE: &core::ffi::CStr = c"/etc/pki/tls/cert.pem";
/// Default hashed directory.
const DEFAULT_CERT_DIR: &core::ffi::CStr = c"/etc/pki/tls/certs";
/// Environment variable overriding the default file.
const CERT_FILE_ENV: &core::ffi::CStr = c"SSL_CERT_FILE";
/// Environment variable overriding the default directory.
const CERT_DIR_ENV: &core::ffi::CStr = c"SSL_CERT_DIR";

// ---------------------------------------------------------------------------
// Default locations
// ---------------------------------------------------------------------------

/// `X509_get_default_cert_file`.
#[unsafe(no_mangle)]
pub extern "C" fn X509_get_default_cert_file() -> *const c_char {
    ffi::guard(core::ptr::null(), || DEFAULT_CERT_FILE.as_ptr())
}

/// `X509_get_default_cert_dir`.
#[unsafe(no_mangle)]
pub extern "C" fn X509_get_default_cert_dir() -> *const c_char {
    ffi::guard(core::ptr::null(), || DEFAULT_CERT_DIR.as_ptr())
}

/// `X509_get_default_cert_file_env`.
#[unsafe(no_mangle)]
pub extern "C" fn X509_get_default_cert_file_env() -> *const c_char {
    ffi::guard(core::ptr::null(), || CERT_FILE_ENV.as_ptr())
}

/// `X509_get_default_cert_dir_env`.
#[unsafe(no_mangle)]
pub extern "C" fn X509_get_default_cert_dir_env() -> *const c_char {
    ffi::guard(core::ptr::null(), || CERT_DIR_ENV.as_ptr())
}

/// Value of an environment variable, or `default`.
fn env_or(var: &core::ffi::CStr, default: &core::ffi::CStr) -> String {
    var.to_str()
        .ok()
        .and_then(|v| std::env::var(v).ok())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| default.to_string_lossy().into_owned())
}

// ---------------------------------------------------------------------------
// X509_VERIFY_PARAM
// ---------------------------------------------------------------------------

/// `X509_VERIFY_PARAM_get_hostflags`.
///
/// # Safety
///
/// `p`: null or valid parameters.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_VERIFY_PARAM_get_hostflags(p: *const Param) -> c_uint {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) `p`: null or live parameters (C contract), read
        // only.
        unsafe { p.as_ref() }.map_or(0, Param::hostflags)
    })
}

/// `X509_VERIFY_PARAM_set1_ip`: expected address (4 or 16 bytes; length 0
/// clears it).
///
/// # Safety
///
/// `p`: valid parameters; `ip`: null or `iplen` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_VERIFY_PARAM_set1_ip(
    p: *mut Param,
    ip: *const c_uchar,
    iplen: usize,
) -> c_int {
    ffi::guard(0, || {
        if !matches!(iplen, 0 | 4 | 16) {
            return 0;
        }
        // SAFETY: (a)–(c) `p`: null or live parameters, exclusive (C
        // contract).
        let Some(p) = (unsafe { param(p) }) else {
            return 0;
        };
        // SAFETY: `ip` readable over `iplen` bytes (contract).
        let Some(b) = (unsafe { ffi::bytes(ip, iplen) }) else {
            return 0;
        };
        p.set_ip((!b.is_empty()).then(|| b.to_vec()));
        1
    })
}

// ---------------------------------------------------------------------------
// X509_OBJECT
// ---------------------------------------------------------------------------

/// `X509_OBJECT`: certificate or CRL (one reference).
pub struct XObject {
    /// `X509_LU_*`.
    kind: c_int,
    /// `X509 *` or `X509_CRL *`.
    ptr: *mut c_void,
}

impl Drop for XObject {
    fn drop(&mut self) {
        match self.kind {
            // SAFETY: reference held by the object.
            LU_X509 => unsafe { X509_free(self.ptr.cast()) },
            // SAFETY: reference held by the object.
            LU_CRL => unsafe { X509_CRL_free(self.ptr.cast()) },
            _ => {}
        }
    }
}

/// `X509_OBJECT_free`.
///
/// # Safety
///
/// `a`: null or owned object.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_OBJECT_free(a: *mut XObject) {
    // SAFETY: allocated by `ffi::into_raw`, handed over (contract).
    ffi::guard((), || unsafe { ffi::free(a) });
}

/// `X509_OBJECT_get_type` (`X509_LU_NONE` = 0 for null).
///
/// # Safety
///
/// `a`: null or valid object.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_OBJECT_get_type(a: *const XObject) -> c_int {
    // SAFETY: (a)–(c) `a`: null or a live object, read only.
    ffi::guard(0, || unsafe { a.as_ref() }.map_or(0, |o| o.kind))
}

/// `X509_OBJECT_get0_X509` (null for a CRL).
///
/// # Safety
///
/// `a`: null or valid object.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_OBJECT_get0_X509(a: *const XObject) -> *mut X509 {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) `a`: null or a live object, read only.
        match unsafe { a.as_ref() } {
            Some(o) if o.kind == LU_X509 => o.ptr.cast(),
            _ => core::ptr::null_mut(),
        }
    })
}

/// `X509_OBJECT_get0_X509_CRL` (null for a certificate).
///
/// # Safety
///
/// `a`: null or valid object.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_OBJECT_get0_X509_CRL(a: *const XObject) -> *mut crate::crl::X509Crl {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) `a`: null or a live object, read only.
        match unsafe { a.as_ref() } {
            Some(o) if o.kind == LU_CRL => o.ptr.cast(),
            _ => core::ptr::null_mut(),
        }
    })
}

/// Name used to order the store's objects (subject or CRL issuer).
///
/// # Safety
///
/// `o`: live object.
unsafe fn object_name(o: &XObject) -> *const X509Name {
    match o.kind {
        // SAFETY: certificate held by the object.
        LU_X509 => unsafe { x509(o.ptr.cast()) }
            .map_or(core::ptr::null(), |c| core::ptr::from_ref(&c.subject)),
        // SAFETY: CRL held by the object.
        _ => unsafe { crate::crl::crl(o.ptr.cast()) }
            .map_or(core::ptr::null(), |c| core::ptr::from_ref(c.issuer())),
    }
}

/// `X509_STORE_get1_objects`: copies of the store's certificates and CRLs,
/// in OpenSSL's order (certificates, then CRLs, each by name).
///
/// # Safety
///
/// `v`: null or valid store.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_STORE_get1_objects(v: *mut Store) -> *mut Stack {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) `v`: null or a live store (C contract).
        let Some(s) = (unsafe { store(v) }) else {
            return core::ptr::null_mut();
        };
        let Ok(g) = s.inner.read() else {
            return core::ptr::null_mut();
        };
        let mut objs: Vec<XObject> = Vec::new();
        for c in g.trust.certificates() {
            // Same object as `X509_STORE_add_cert`'s if there is one.
            let own = g.certs.iter().copied().find(|&p| {
                // SAFETY: references held by the store.
                unsafe { x509(p) }
                    .and_then(X509::encode)
                    .is_some_and(|d| d == c.der())
            });
            let ptr = match own {
                Some(p) => {
                    // SAFETY: live certificate held by the store.
                    if let Some(x) = unsafe { x509(p) } {
                        x.up_ref();
                    }
                    p
                }
                None => from_pki(c),
            };
            if !ptr.is_null() {
                objs.push(XObject {
                    kind: LU_X509,
                    ptr: ptr.cast(),
                });
            }
        }
        for c in g.trust.crls() {
            let p = X509Crl::from_der_raw(c.der());
            if !p.is_null() {
                objs.push(XObject {
                    kind: LU_CRL,
                    ptr: p.cast(),
                });
            }
        }
        drop(g);
        objs.sort_by(|a, b| {
            a.kind.cmp(&b.kind).then_with(|| {
                // SAFETY: live objects built above; names owned by them.
                let na = unsafe { object_name(a) };
                // SAFETY: live object built above.
                let nb = unsafe { object_name(b) };
                // SAFETY: names owned by the live objects above.
                let r = unsafe { crate::x509::X509_NAME_cmp(na, nb) };
                r.cmp(&0)
            })
        });
        let st = new_stack();
        // SAFETY: stack just created, exclusively owned here.
        if let Some(sk) = unsafe { st.as_mut() } {
            for o in objs {
                sk.push_ptr(ffi::into_raw(o).cast());
            }
        }
        st
    })
}

// ---------------------------------------------------------------------------
// X509_LOOKUP
// ---------------------------------------------------------------------------

/// `X509_LOOKUP_METHOD` (static).
pub struct LookupMethod {
    /// 1: file, 2: hashed directory.
    kind: u8,
}

/// `X509_LOOKUP_file` method.
static FILE_METHOD: LookupMethod = LookupMethod { kind: 1 };
/// `X509_LOOKUP_hash_dir` method.
static DIR_METHOD: LookupMethod = LookupMethod { kind: 2 };

/// `X509_LOOKUP`: method and store (owned by the store).
pub struct Lookup {
    /// Method kind.
    kind: u8,
    /// Store (not counted: the store owns the lookup).
    store: *mut Store,
}

/// `X509_LOOKUP_file`.
#[unsafe(no_mangle)]
pub extern "C" fn X509_LOOKUP_file() -> *mut LookupMethod {
    ffi::guard(core::ptr::null_mut(), || {
        core::ptr::from_ref(&FILE_METHOD).cast_mut()
    })
}

/// `X509_LOOKUP_hash_dir`.
#[unsafe(no_mangle)]
pub extern "C" fn X509_LOOKUP_hash_dir() -> *mut LookupMethod {
    ffi::guard(core::ptr::null_mut(), || {
        core::ptr::from_ref(&DIR_METHOD).cast_mut()
    })
}

/// `X509_STORE_add_lookup`: the store's lookup for `m` (created once).
///
/// # Safety
///
/// `v`: valid store; `m`: method from `X509_LOOKUP_file` /
/// `X509_LOOKUP_hash_dir`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_STORE_add_lookup(v: *mut Store, m: *mut LookupMethod) -> *mut Lookup {
    ffi::guard(core::ptr::null_mut(), || {
        let kind = if core::ptr::eq(m, &FILE_METHOD) {
            FILE_METHOD.kind
        } else if core::ptr::eq(m, &DIR_METHOD) {
            DIR_METHOD.kind
        } else {
            return core::ptr::null_mut();
        };
        // SAFETY: (a)–(c) `v`: null or a live store (C contract).
        let Some(s) = (unsafe { store(v) }) else {
            return core::ptr::null_mut();
        };
        let Ok(mut g) = s.inner.write() else {
            return core::ptr::null_mut();
        };
        if let Some(l) = g.lookups.iter_mut().find(|l| l.kind == kind) {
            return core::ptr::from_mut::<Lookup>(l);
        }
        let mut b = Box::new(Lookup { kind, store: v });
        let p = core::ptr::from_mut::<Lookup>(&mut b);
        g.lookups.push(b);
        p
    })
}

/// Loads a trust file into the lookup's store (`X509_load_cert_crl_file`
/// or, in DER, `X509_load_cert_file`): 1 or 0.
fn load_file(st: *mut Store, path: &str, filetype: c_long) -> c_int {
    // SAFETY: (a)–(c) `st`: the lookup's live store (C contract).
    unsafe {
        with_store_changed(st, 0, |s| {
            if filetype == FILETYPE_ASN1 {
                let added = std::fs::read(path)
                    .ok()
                    .and_then(|d| pki_x509::X509::from_der(d).ok())
                    .and_then(|x| s.trust.try_add(x).ok());
                if added.is_none() {
                    raise!(LIB_X509, ERR_R_ASN1_LIB, c"X509_load_cert_file_ex");
                    return 0;
                }
                return 1;
            }
            match s.trust.load_file(Path::new(path)) {
                Ok(n) if n > 0 => 1,
                _ => {
                    raise!(LIB_X509, 0x80000 | 2, c"X509_load_cert_crl_file_ex");
                    0
                }
            }
        })
    }
}

/// `X509_LOOKUP_ctrl`: `X509_L_FILE_LOAD` (file lookup; PEM, DER or the
/// default file) and `X509_L_ADD_DIR` (directory lookup; `:`-separated
/// list, or the default directory). Other commands: 0.
///
/// # Safety
///
/// `ctx`: valid lookup; `argc`: null or valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_LOOKUP_ctrl(
    ctx: *mut Lookup,
    cmd: c_int,
    argc: *const c_char,
    argl: c_long,
    _ret: *mut *mut c_char,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) `ctx`: null or a live lookup owned by its store.
        let Some(l) = (unsafe { ctx.as_ref() }) else {
            return 0;
        };
        // SAFETY: bounded C string (contract).
        let arg = unsafe { ffi::cstr_utf8(argc) };
        match (l.kind, cmd) {
            (1, L_FILE_LOAD) => {
                if argl == FILETYPE_DEFAULT {
                    let f = env_or(CERT_FILE_ENV, DEFAULT_CERT_FILE);
                    let ok = load_file(l.store, &f, FILETYPE_PEM);
                    if ok == 0 {
                        raise!(LIB_X509, X509_R_LOADING_DEFAULTS, c"by_file_ctrl_ex");
                    }
                    return ok;
                }
                arg.map_or(0, |f| load_file(l.store, f, argl))
            }
            (2, L_ADD_DIR) => {
                let dirs = if argl == FILETYPE_DEFAULT {
                    env_or(CERT_DIR_ENV, DEFAULT_CERT_DIR)
                } else {
                    match arg {
                        Some(a) => a.to_owned(),
                        None => return 0,
                    }
                };
                // SAFETY: (a)–(c) the lookup's live store.
                unsafe {
                    with_store_changed(l.store, 0, |s| {
                        for d in dirs.split(':').filter(|d| !d.is_empty()) {
                            s.trust.add_dir(Path::new(d));
                        }
                        1
                    })
                }
            }
            _ => 0,
        }
    })
}

/// `X509_load_crl_file`: CRLs of a PEM file (number loaded) or one DER
/// CRL (1); 0 on error or for a null `file`.
///
/// # Safety
///
/// `ctx`: valid lookup; `file`: null or valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_load_crl_file(
    ctx: *mut Lookup,
    file: *const c_char,
    type_: c_int,
) -> c_int {
    const FUNC: &core::ffi::CStr = c"X509_load_crl_file";
    ffi::guard(0, || {
        // SAFETY: (a)–(c) `ctx`: null or a live lookup owned by its store.
        let Some(l) = (unsafe { ctx.as_ref() }) else {
            return 0;
        };
        if file.is_null() {
            return 0;
        }
        // SAFETY: bounded C string (contract).
        let Some(Ok(data)) = (unsafe { ffi::cstr_utf8(file) }).map(std::fs::read) else {
            raise!(LIB_X509, ERR_R_SYS_LIB, FUNC);
            return 0;
        };
        let crls = match c_long::from(type_) {
            FILETYPE_PEM => match pki_x509::Crl::all_from_pem(&data) {
                Ok(v) if !v.is_empty() => v,
                _ => {
                    raise!(LIB_X509, X509_R_NO_CRL_FOUND, FUNC);
                    return 0;
                }
            },
            FILETYPE_ASN1 => match pki_x509::Crl::from_der(data) {
                Ok(c) => vec![c],
                Err(_) => {
                    raise!(LIB_X509, ERR_R_ASN1_LIB, FUNC);
                    return 0;
                }
            },
            _ => {
                raise!(LIB_X509, X509_R_BAD_X509_FILETYPE, FUNC);
                return 0;
            }
        };
        let n = c_int::try_from(crls.len()).unwrap_or(c_int::MAX);
        // SAFETY: (a)–(c) the lookup's live store.
        unsafe {
            with_store_changed(l.store, 0, |s| {
                for c in crls {
                    if s.trust.try_add_crl(c).is_err() {
                        raise!(LIB_X509, 0x80000 | 262, c"X509_STORE_add_crl");
                        return 0;
                    }
                }
                n
            })
        }
    })
}

// ---------------------------------------------------------------------------
// X509_STORE_CTX
// ---------------------------------------------------------------------------

/// `X509_STORE_CTX_get1_issuer`: issuer of `x` among the context store's
/// certificates (first one valid now, otherwise the last match): 1 with
/// a reference in `*issuer`, 0 if none (`*issuer` then unchanged).
///
/// # Safety
///
/// `issuer`: writable; `ctx`: valid context; `x`: valid certificate.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_STORE_CTX_get1_issuer(
    issuer: *mut *mut X509,
    ctx: *mut StoreCtx,
    x: *const X509,
) -> c_int {
    ffi::guard(-1, || {
        if issuer.is_null() {
            return -1;
        }
        // SAFETY: (a)–(c) `ctx`, `x`: null or live objects (C contract).
        let (Some(c), Some(cert)) = (unsafe { crate::x509_vfy::ctx(ctx) }, unsafe { x509(x) })
        else {
            return 0;
        };
        let Some(pki) = cert.pki() else { return 0 };
        let Ok(parsed) = pki.cert() else { return 0 };
        // SAFETY: (a)–(c) the context's store (one reference held).
        let Some(s) = (unsafe { store(c.store) }) else {
            return 0;
        };
        let candidates = match s.inner.read() {
            Ok(g) => g.trust.by_subject_name(&parsed.issuer),
            Err(_) => return 0,
        };
        let mut chosen: *mut X509 = core::ptr::null_mut();
        for cand in &candidates {
            let p = from_pki(cand);
            // SAFETY: `p` new (or null); `x` live.
            let ok =
                !p.is_null() && unsafe { crate::x509::X509_check_issued(p, x.cast_mut()) } == 0;
            if !ok {
                // SAFETY: reference created above.
                unsafe { X509_free(p) };
                continue;
            }
            // SAFETY: reference of the previous match.
            unsafe { X509_free(chosen) };
            chosen = p;
            let valid = cand
                .cert()
                .ok()
                .zip(formats_store::der::Time::now().ok())
                .is_some_and(|(cc, now)| cc.not_before <= now && now <= cc.not_after);
            if valid {
                break;
            }
        }
        if chosen.is_null() {
            return 0;
        }
        // SAFETY: `issuer` writable (contract); reference handed over.
        unsafe { issuer.write_unaligned(chosen) };
        1
    })
}

/// `X509_STORE_CTX_get0_current_issuer`: issuer of the current certificate
/// (during the verification callback, otherwise in the built chain; itself
/// at the top), null without one.
///
/// # Safety
///
/// `ctx`: null or valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_STORE_CTX_get0_current_issuer(ctx: *const StoreCtx) -> *mut X509 {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) `ctx`: null or a live context, read only.
        let Some(c) = (unsafe { ctx.as_ref() }) else {
            return core::ptr::null_mut();
        };
        if !c.current_issuer.is_null() {
            return c.current_issuer;
        }
        // SAFETY: the context's chain (or null).
        let Some(items) = (unsafe { stack(c.chain) }).map(Stack::items) else {
            return core::ptr::null_mut();
        };
        let Some(i) = items.iter().position(|&p| p.cast::<X509>() == c.current) else {
            return core::ptr::null_mut();
        };
        items
            .get(i + 1)
            .or_else(|| items.get(i))
            .map_or(core::ptr::null_mut(), |p| p.cast())
    })
}
