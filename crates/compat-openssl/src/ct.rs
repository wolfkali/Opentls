//! Certificate Transparency objects of libcrypto (`<openssl/ct.h>`,
//! RFC 6962, decisions.md §1.32): `SCT`, `CTLOG`, `CTLOG_STORE` and
//! `CT_POLICY_EVAL_CTX`.
//!
//! Thin façade over `pki_x509::ct`: SCT list parsing, log list files
//! (`CTLOG_STORE_load_file`) and SCT verification live there. Behaviour of
//! OpenSSL 4.0 kept: validation statuses and their order of checks,
//! entry type set by the source (X.509v3 extension: precertificate; TLS
//! extension and OCSP response: certificate), a log list file with an
//! invalid entry still loads the valid logs but fails, default policy time
//! five minutes ahead (`SCT_CLOCK_DRIFT_TOLERANCE`).
//!
//! Deviations (stricter, documented in `docs/compat-openssl-abi.md`): log
//! keys are ECDSA P-256 or RSA of at least 2048 bits (others refused when
//! loaded, `CT_R_LOG_CONF_INVALID_KEY`); an SCT must announce SHA-256 with
//! the signature algorithm of its log's key; log list files use a strict
//! subset of the configuration syntax (no variables, quotes or escapes);
//! `CTLOG_STORE_get0_log_by_id` compares at most `len` bytes and never
//! reads past them.

use crate::err::{lib, raise};
use crate::ffi;
use crate::pkey::{EVP_PKEY_free, EvpPkey};
use crate::stack::Stack;
use crate::x509::{X509, X509_free, X509_up_ref};
use core::ffi::{CStr, c_char, c_int};
use pki_x509::ct::{self as core_ct, LogEntryProblem, LogEntryType, SctSource, SctStatus};
use std::ffi::CString;

/// `ERR_LIB_CT`.
const LIB_CT: c_int = 50;
/// `ERR_LIB_CONF`.
const LIB_CONF: c_int = 14;
/// `ERR_LIB_BIO`.
const LIB_BIO: c_int = 32;
/// `CT_R_BASE64_DECODE_ERROR`.
const CT_R_BASE64_DECODE_ERROR: c_int = 108;
/// `CT_R_LOG_CONF_INVALID`.
const CT_R_LOG_CONF_INVALID: c_int = 109;
/// `CT_R_LOG_CONF_INVALID_KEY`.
const CT_R_LOG_CONF_INVALID_KEY: c_int = 110;
/// `CT_R_LOG_CONF_MISSING_DESCRIPTION`.
const CT_R_LOG_CONF_MISSING_DESCRIPTION: c_int = 111;
/// `CT_R_LOG_CONF_MISSING_KEY`.
const CT_R_LOG_CONF_MISSING_KEY: c_int = 112;
/// `CONF_R_NO_VALUE`.
const CONF_R_NO_VALUE: c_int = 108;
/// `CONF_R_NO_SUCH_FILE`.
const CONF_R_NO_SUCH_FILE: c_int = 114;
/// `BIO_R_NO_SUCH_FILE`.
const BIO_R_NO_SUCH_FILE: c_int = 128;
/// `ERR_R_SYS_LIB`.
const R_SYS_LIB: c_int = 2 | (0x2 << 18);
/// `ERR_R_PASSED_NULL_PARAMETER`.
const R_PASSED_NULL_PARAMETER: c_int = crate::err::reason::PASSED_NULL_PARAMETER;

/// `SCT_VERSION_NOT_SET`.
const VERSION_NOT_SET: c_int = -1;
/// `CT_LOG_ENTRY_TYPE_NOT_SET`.
const ENTRY_NOT_SET: c_int = -1;
/// `SCT_SOURCE_UNKNOWN`.
const SOURCE_UNKNOWN: c_int = 0;
/// `NID_undef`.
const NID_UNDEF: c_int = 0;
/// `NID_sha256WithRSAEncryption`.
const NID_SHA256_RSA: c_int = 668;
/// `NID_ecdsa_with_SHA256`.
const NID_ECDSA_SHA256: c_int = 794;
/// `SCT_CLOCK_DRIFT_TOLERANCE` (seconds).
const CLOCK_DRIFT: u64 = 300;
/// Default log list file (`X509_get_default_cert_area()/ct_log_list.cnf`).
const DEFAULT_LOG_LIST: &str = "/etc/pki/tls/ct_log_list.cnf";
/// Environment variable naming another default file.
const LOG_LIST_ENV: &str = "CTLOG_FILE";

// ---------------------------------------------------------------------------
// SCT
// ---------------------------------------------------------------------------

/// `SCT`.
pub struct Sct {
    /// Parsed SCT.
    sct: core_ct::Sct,
    /// Where it was found (`None`: unknown).
    source: Option<SctSource>,
    /// Last validation status.
    status: SctStatus,
}

impl Sct {
    /// SCT `sct` found in `source`.
    pub(crate) const fn new(sct: core_ct::Sct, source: SctSource) -> Self {
        Self {
            sct,
            source: Some(source),
            status: SctStatus::NotSet,
        }
    }
}

/// `sct_source_t` of a source.
const fn source_code(s: Option<SctSource>) -> c_int {
    match s {
        None => SOURCE_UNKNOWN,
        Some(SctSource::TlsExtension) => 1,
        Some(SctSource::X509Extension) => 2,
        Some(SctSource::OcspResponse) => 3,
    }
}

/// `sct_validation_status_t` of a status.
const fn status_code(s: SctStatus) -> c_int {
    match s {
        SctStatus::NotSet => 0,
        SctStatus::UnknownLog => 1,
        SctStatus::Valid => 2,
        SctStatus::Invalid => 3,
        SctStatus::Unverified => 4,
        SctStatus::UnknownVersion => 5,
    }
}

/// Builds a new `STACK_OF(SCT)` from parsed SCTs of one source, in the
/// order OpenSSL's `ct_move_scts` leaves them (reversed), appended to `st`.
pub(crate) fn push_scts(st: *mut Stack, scts: Vec<core_ct::Sct>, source: SctSource) {
    // SAFETY: (a)–(c) `st`: a live stack owned by the caller, borrowed
    // exclusively for the call.
    let Some(s) = (unsafe { crate::stack::stack_mut(st) }) else {
        return;
    };
    for sct in scts.into_iter().rev() {
        s.push_ptr(ffi::into_raw(Sct::new(sct, source)).cast());
    }
}

/// Shared reference to an `SCT`.
///
/// # Safety
///
/// `p`: null or a live `SCT` of this library.
unsafe fn sct<'a>(p: *const Sct) -> Option<&'a Sct> {
    // SAFETY: (a) null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    unsafe { ffi::handle(p) }
}

/// `SCT_free`.
///
/// # Safety
///
/// `p`: null or an `SCT` of this library, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SCT_free(p: *mut Sct) {
    // SAFETY: (a)–(b) null or allocated by this library and not yet freed (C
    // contract); (c) ownership handed over.
    ffi::guard((), || unsafe { ffi::free(p) });
}

/// `SCT_LIST_free`: frees the SCTs and the stack.
///
/// # Safety
///
/// `st`: null or a `STACK_OF(SCT)` of this library, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SCT_LIST_free(st: *mut Stack) {
    ffi::guard((), || {
        // SAFETY: (a)–(c) null or a live stack handed over by the caller.
        if let Some(s) = unsafe { crate::stack::stack(st) } {
            for &p in s.items() {
                // SAFETY: elements are `SCT`s of this library owned by the
                // stack (contract).
                unsafe { ffi::free(p.cast::<Sct>()) };
            }
        }
        // SAFETY: stack created by this library, handed over.
        unsafe { ffi::free(st) };
    });
}

/// `SCT_get_version`: 0 (`SCT_VERSION_V1`) or `SCT_VERSION_NOT_SET`.
///
/// # Safety
///
/// `p`: null or a valid `SCT`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SCT_get_version(p: *const Sct) -> c_int {
    ffi::guard(VERSION_NOT_SET, || {
        // SAFETY: see `sct`.
        match unsafe { sct(p) } {
            Some(s) if s.sct.is_v1() => 0,
            _ => VERSION_NOT_SET,
        }
    })
}

/// `SCT_get_log_entry_type`.
///
/// # Safety
///
/// `p`: null or a valid `SCT`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SCT_get_log_entry_type(p: *const Sct) -> c_int {
    ffi::guard(ENTRY_NOT_SET, || {
        // SAFETY: see `sct`.
        match unsafe { sct(p) }.and_then(|s| s.source) {
            Some(src) => c_int::from(src.entry_type().code()),
            None => ENTRY_NOT_SET,
        }
    })
}

/// `SCT_get0_log_id`: length of the log identifier, `*id` pointing to it.
///
/// # Safety
///
/// `p`: null or a valid `SCT`; `id`: writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SCT_get0_log_id(p: *const Sct, id: *mut *mut u8) -> usize {
    ffi::guard(0, || {
        // SAFETY: see `sct`.
        let Some(s) = (unsafe { sct(p) }) else {
            return 0;
        };
        let v = s.sct.log_id();
        // SAFETY: (a)–(c) `id`: null (ignored) or writable (contract).
        unsafe { ffi::set(id, v.as_ptr().cast_mut()) };
        v.len()
    })
}

/// `SCT_get_timestamp` (ms since the epoch).
///
/// # Safety
///
/// `p`: null or a valid `SCT`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SCT_get_timestamp(p: *const Sct) -> u64 {
    // SAFETY: see `sct`.
    ffi::guard(0, || unsafe { sct(p) }.map_or(0, |s| s.sct.timestamp()))
}

/// `SCT_get_signature_nid`: `NID_ecdsa_with_SHA256`,
/// `NID_sha256WithRSAEncryption` or `NID_undef`.
///
/// # Safety
///
/// `p`: null or a valid `SCT`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SCT_get_signature_nid(p: *const Sct) -> c_int {
    ffi::guard(NID_UNDEF, || {
        // SAFETY: see `sct`.
        let Some(s) = (unsafe { sct(p) }) else {
            return NID_UNDEF;
        };
        if !s.sct.is_v1() || s.sct.hash_algorithm() != 4 {
            return NID_UNDEF;
        }
        match s.sct.signature_algorithm() {
            1 => NID_SHA256_RSA,
            3 => NID_ECDSA_SHA256,
            _ => NID_UNDEF,
        }
    })
}

/// `SCT_get0_extensions`.
///
/// # Safety
///
/// `p`: null or a valid `SCT`; `ext`: writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SCT_get0_extensions(p: *const Sct, ext: *mut *mut u8) -> usize {
    ffi::guard(0, || {
        // SAFETY: see `sct`.
        let Some(s) = (unsafe { sct(p) }) else {
            return 0;
        };
        let v = s.sct.extensions();
        let ptr = if v.is_empty() {
            core::ptr::null_mut()
        } else {
            v.as_ptr().cast_mut()
        };
        // SAFETY: (a)–(c) `ext`: null (ignored) or writable (contract).
        unsafe { ffi::set(ext, ptr) };
        v.len()
    })
}

/// `SCT_get0_signature`.
///
/// # Safety
///
/// `p`: null or a valid `SCT`; `sig`: writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SCT_get0_signature(p: *const Sct, sig: *mut *mut u8) -> usize {
    ffi::guard(0, || {
        // SAFETY: see `sct`.
        let Some(s) = (unsafe { sct(p) }) else {
            return 0;
        };
        let v = s.sct.signature();
        // SAFETY: (a)–(c) `sig`: null (ignored) or writable (contract).
        unsafe { ffi::set(sig, v.as_ptr().cast_mut()) };
        v.len()
    })
}

/// `SCT_get_source`.
///
/// # Safety
///
/// `p`: null or a valid `SCT`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SCT_get_source(p: *const Sct) -> c_int {
    ffi::guard(SOURCE_UNKNOWN, || {
        // SAFETY: see `sct`.
        unsafe { sct(p) }.map_or(SOURCE_UNKNOWN, |s| source_code(s.source))
    })
}

/// `SCT_get_validation_status`.
///
/// # Safety
///
/// `p`: null or a valid `SCT`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SCT_get_validation_status(p: *const Sct) -> c_int {
    // SAFETY: see `sct`.
    ffi::guard(0, || unsafe { sct(p) }.map_or(0, |s| status_code(s.status)))
}

/// `SCT_validation_status_string`.
///
/// # Safety
///
/// `p`: null or a valid `SCT`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SCT_validation_status_string(p: *const Sct) -> *const c_char {
    ffi::guard(core::ptr::null(), || {
        // SAFETY: see `sct`.
        let s: &CStr = match unsafe { sct(p) }.map(|s| s.status) {
            Some(SctStatus::NotSet) => c"not set",
            Some(SctStatus::UnknownVersion) => c"unknown SCT version",
            Some(SctStatus::UnknownLog) => c"unknown log",
            Some(SctStatus::Unverified) => c"unverified",
            Some(SctStatus::Invalid) => c"invalid",
            Some(SctStatus::Valid) => c"valid",
            None => c"unknown status",
        };
        s.as_ptr()
    })
}

// ---------------------------------------------------------------------------
// CTLOG
// ---------------------------------------------------------------------------

/// `CTLOG`.
pub struct CtLog {
    /// Log (key, identifier, name).
    log: core_ct::CtLog,
    /// Name as a C string.
    name: CString,
    /// Public key (one reference).
    pkey: *mut EvpPkey,
}

impl Drop for CtLog {
    fn drop(&mut self) {
        // SAFETY: reference held by the log (null accepted).
        unsafe { EVP_PKEY_free(self.pkey) };
    }
}

impl CtLog {
    /// C object of `log`.
    fn new(log: core_ct::CtLog, func: &CStr) -> Option<Self> {
        let name = CString::new(log.name().replace('\0', "")).ok()?;
        let pkey = crate::pkey::from_store_public(log.public_key().clone(), func)?;
        Some(Self { log, name, pkey })
    }
}

/// Log from a base64 DER `SubjectPublicKeyInfo`; errors recorded as
/// OpenSSL does.
fn log_from_base64(b64: &[u8], name: &str, func: &CStr) -> Option<CtLog> {
    let der = match formats_store::base64::decode_public_to_vec(b64) {
        Ok(d) if !d.is_empty() => d,
        _ => {
            raise!(LIB_CT, CT_R_BASE64_DECODE_ERROR, func);
            raise!(LIB_CT, CT_R_LOG_CONF_INVALID_KEY, func);
            return None;
        }
    };
    let Ok(log) = core_ct::CtLog::from_spki_der(name, &der) else {
        raise!(LIB_CT, CT_R_LOG_CONF_INVALID_KEY, func);
        return None;
    };
    CtLog::new(log, func)
}

/// `CTLOG_new_from_base64`: new log in `*out`; 1 on success.
///
/// # Safety
///
/// `out`: writable; `b64`, `name`: C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CTLOG_new_from_base64(
    out: *mut *mut CtLog,
    b64: *const c_char,
    name: *const c_char,
) -> c_int {
    ffi::guard(0, || {
        const FUNC: &CStr = c"CTLOG_new_from_base64";
        // SAFETY: (a)–(c) bounded C string (contract), read only.
        let b = unsafe { ffi::cstr(b64) };
        // SAFETY: as above.
        let n = unsafe { ffi::cstr(name) };
        let (Some(b), Some(n), false) = (b, n, out.is_null()) else {
            raise!(LIB_CT, R_PASSED_NULL_PARAMETER, FUNC);
            return 0;
        };
        let Some(log) = log_from_base64(b, &String::from_utf8_lossy(n), FUNC) else {
            return 0;
        };
        // SAFETY: (a)–(c) `out` non-null and writable (contract).
        unsafe { ffi::set(out, ffi::into_raw(log)) };
        1
    })
}

/// `CTLOG_free`.
///
/// # Safety
///
/// `p`: null or a `CTLOG` of this library not held by a store, not used
/// afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CTLOG_free(p: *mut CtLog) {
    // SAFETY: (a)–(b) null or allocated by this library and not yet freed (C
    // contract); (c) ownership handed over.
    ffi::guard((), || unsafe { ffi::free(p) });
}

/// `CTLOG_get0_name`.
///
/// # Safety
///
/// `p`: null or a valid `CTLOG`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CTLOG_get0_name(p: *const CtLog) -> *const c_char {
    ffi::guard(core::ptr::null(), || {
        // SAFETY: (a)–(c) null or a live log of this library, read only.
        unsafe { ffi::handle(p) }.map_or(core::ptr::null(), |l| l.name.as_ptr())
    })
}

/// `CTLOG_get0_log_id`.
///
/// # Safety
///
/// `p`: null or a valid `CTLOG`; `id`, `len`: writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CTLOG_get0_log_id(p: *const CtLog, id: *mut *const u8, len: *mut usize) {
    ffi::guard((), || {
        // SAFETY: (a)–(c) null or a live log of this library, read only.
        let Some(l) = (unsafe { ffi::handle(p) }) else {
            return;
        };
        // SAFETY: (a)–(c) null (ignored) or writable (contract).
        unsafe {
            ffi::set(id, l.log.id().as_ptr());
        }
        // SAFETY: (a)–(c) null (ignored) or writable (contract).
        unsafe {
            ffi::set(len, l.log.id().len());
        }
    });
}

/// `CTLOG_get0_public_key`.
///
/// # Safety
///
/// `p`: null or a valid `CTLOG`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CTLOG_get0_public_key(p: *const CtLog) -> *mut EvpPkey {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) null or a live log of this library, read only.
        unsafe { ffi::handle(p) }.map_or(core::ptr::null_mut(), |l| l.pkey)
    })
}

// ---------------------------------------------------------------------------
// CTLOG_STORE
// ---------------------------------------------------------------------------

/// `CTLOG_STORE`.
#[derive(Default)]
pub struct CtLogStore {
    /// Logs (boxed: `CTLOG_STORE_get0_log_by_id` hands out stable
    /// pointers).
    #[allow(clippy::vec_box)]
    logs: Vec<Box<CtLog>>,
}

impl CtLogStore {
    /// Core logs (for validation).
    pub(crate) fn core_logs(&self) -> Vec<core_ct::CtLog> {
        self.logs.iter().map(|l| l.log.clone()).collect()
    }
}

/// Shared reference to a store.
///
/// # Safety
///
/// `p`: null or a live store of this library.
pub(crate) unsafe fn store<'a>(p: *const CtLogStore) -> Option<&'a CtLogStore> {
    // SAFETY: (a) null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    unsafe { ffi::handle(p) }
}

/// `CTLOG_STORE_new`.
#[unsafe(no_mangle)]
pub extern "C" fn CTLOG_STORE_new() -> *mut CtLogStore {
    ffi::guard(core::ptr::null_mut(), || {
        ffi::into_raw(CtLogStore::default())
    })
}

/// `CTLOG_STORE_free`.
///
/// # Safety
///
/// `p`: null or a store of this library, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CTLOG_STORE_free(p: *mut CtLogStore) {
    // SAFETY: (a)–(b) null or allocated by this library and not yet freed (C
    // contract); (c) ownership handed over.
    ffi::guard((), || unsafe { ffi::free(p) });
}

/// `CTLOG_STORE_get0_log_by_id`.
///
/// # Safety
///
/// `p`: null or a valid store; `id`: readable over `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CTLOG_STORE_get0_log_by_id(
    p: *const CtLogStore,
    id: *const u8,
    len: usize,
) -> *const CtLog {
    ffi::guard(core::ptr::null(), || {
        let len = len.min(core_ct::LOG_ID_LEN);
        // SAFETY: (a)–(c) null or a live store (contract); `id` readable over
        // `len` bytes (contract, at most 32 read), read only.
        let (Some(s), Some(id)) = (unsafe { store(p) }, unsafe { ffi::bytes(id, len) }) else {
            return core::ptr::null();
        };
        if id.is_empty() {
            return core::ptr::null();
        }
        s.logs
            .iter()
            .find(|l| l.log.id().starts_with(id))
            .map_or(core::ptr::null(), |l| &raw const **l)
    })
}

/// Reads a log list file, recording errors as OpenSSL's `NCONF_load` /
/// `BIO_new_file` do.
fn read_file(path: &[u8], func: &CStr) -> Option<Vec<u8>> {
    use std::io::Read;
    use std::os::unix::ffi::OsStrExt;
    let name = std::ffi::OsStr::from_bytes(path);
    let f = match std::fs::File::open(name) {
        Ok(f) => f,
        Err(e) => {
            let code = e.raw_os_error().unwrap_or(0);
            let data = format!("calling fopen({}, rb)", String::from_utf8_lossy(path));
            raise!(lib::SYS, code, func, &data);
            // ENOENT (2), ENXIO (6).
            if code == 2 || code == 6 {
                raise!(LIB_BIO, BIO_R_NO_SUCH_FILE, func);
            } else {
                raise!(LIB_BIO, R_SYS_LIB, func);
            }
            raise!(LIB_CONF, CONF_R_NO_SUCH_FILE, func);
            return None;
        }
    };
    let mut out = Vec::new();
    let limit = u64::try_from(core_ct::MAX_LOG_LIST_FILE).unwrap_or(u64::MAX);
    f.take(limit.saturating_add(1)).read_to_end(&mut out).ok()?;
    Some(out)
}

/// `CTLOG_STORE_load_file` behind both loaders.
fn load_file(st: &mut CtLogStore, path: &[u8]) -> c_int {
    const FUNC: &CStr = c"CTLOG_STORE_load_file";
    let Some(text) = read_file(path, FUNC) else {
        raise!(LIB_CT, CT_R_LOG_CONF_INVALID, FUNC);
        return 0;
    };
    let Ok(f) = core_ct::parse_log_list_file(&text) else {
        raise!(LIB_CT, CT_R_LOG_CONF_INVALID, FUNC);
        return 0;
    };
    if f.missing_enabled_logs {
        raise!(LIB_CONF, CONF_R_NO_VALUE, FUNC, "name=enabled_logs");
        raise!(LIB_CT, CT_R_LOG_CONF_INVALID, FUNC);
        return 0;
    }
    for p in &f.problems {
        match p {
            LogEntryProblem::MissingDescription => {
                raise!(LIB_CONF, CONF_R_NO_VALUE, FUNC, "name=description");
                raise!(LIB_CT, CT_R_LOG_CONF_MISSING_DESCRIPTION, FUNC);
            }
            LogEntryProblem::MissingKey => {
                raise!(LIB_CONF, CONF_R_NO_VALUE, FUNC, "name=key");
                raise!(LIB_CT, CT_R_LOG_CONF_MISSING_KEY, FUNC);
            }
            LogEntryProblem::InvalidBase64 => {
                raise!(LIB_CT, CT_R_BASE64_DECODE_ERROR, FUNC);
                raise!(LIB_CT, CT_R_LOG_CONF_INVALID_KEY, FUNC);
            }
            LogEntryProblem::InvalidKey => {
                raise!(LIB_CT, CT_R_LOG_CONF_INVALID_KEY, FUNC);
            }
        }
    }
    let mut invalid = f.invalid_entries;
    for log in f.logs {
        match CtLog::new(log, FUNC) {
            Some(l) => st.logs.push(Box::new(l)),
            None => invalid += 1,
        }
    }
    if invalid > 0 {
        raise!(LIB_CT, CT_R_LOG_CONF_INVALID, FUNC);
        return 0;
    }
    1
}

/// `CTLOG_STORE_load_file`: adds the enabled logs of the file `file`; 0 if
/// the file is unreadable or one entry is invalid (the valid ones are kept).
///
/// # Safety
///
/// `p`: null or a valid store; `file`: C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CTLOG_STORE_load_file(p: *mut CtLogStore, file: *const c_char) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) null or a live store, borrowed exclusively (the C
        // API forbids concurrent use); bounded C string, read only.
        let (Some(st), Some(path)) = (unsafe { ffi::handle_mut(p) }, unsafe { ffi::cstr(file) })
        else {
            raise!(LIB_CT, R_PASSED_NULL_PARAMETER, c"CTLOG_STORE_load_file");
            return 0;
        };
        load_file(st, path)
    })
}

/// Default log list file: `$CTLOG_FILE`, else the distribution's.
pub(crate) fn default_file() -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    std::env::var_os(LOG_LIST_ENV).map_or_else(
        || DEFAULT_LOG_LIST.as_bytes().to_vec(),
        |v| v.as_bytes().to_vec(),
    )
}

/// `CTLOG_STORE_load_default_file`.
///
/// # Safety
///
/// `p`: null or a valid store.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CTLOG_STORE_load_default_file(p: *mut CtLogStore) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) null or a live store, borrowed exclusively.
        let Some(st) = (unsafe { ffi::handle_mut(p) }) else {
            return 0;
        };
        load_file(st, &default_file())
    })
}

/// Loads `path` (or the default file) into the store `p`.
///
/// # Safety
///
/// `p`: null or a live store, not used elsewhere during the call.
pub(crate) unsafe fn load_into(p: *mut CtLogStore, path: Option<&[u8]>) -> c_int {
    // SAFETY: (a)–(c) contract of this function.
    let Some(st) = (unsafe { ffi::handle_mut(p) }) else {
        return 0;
    };
    match path {
        Some(path) => load_file(st, path),
        None => load_file(st, &default_file()),
    }
}

// ---------------------------------------------------------------------------
// CT_POLICY_EVAL_CTX and validation
// ---------------------------------------------------------------------------

/// `CT_POLICY_EVAL_CTX`.
pub struct CtPolicyEvalCtx {
    /// Certificate (one reference).
    pub(crate) cert: *mut X509,
    /// Issuer (one reference).
    pub(crate) issuer: *mut X509,
    /// Log store (borrowed).
    pub(crate) store: *const CtLogStore,
    /// Time (ms since the epoch).
    pub(crate) time_ms: u64,
}

impl Drop for CtPolicyEvalCtx {
    fn drop(&mut self) {
        // SAFETY: references held by the context (null accepted).
        unsafe { X509_free(self.cert) };
        // SAFETY: as above.
        unsafe { X509_free(self.issuer) };
    }
}

impl CtPolicyEvalCtx {
    /// Empty context at `(now + 300 s)` (OpenSSL's default).
    pub(crate) fn new() -> Self {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        Self {
            cert: core::ptr::null_mut(),
            issuer: core::ptr::null_mut(),
            store: core::ptr::null(),
            time_ms: now.saturating_add(CLOCK_DRIFT).saturating_mul(1000),
        }
    }

    /// Replaces a held certificate with `x` (reference taken).
    ///
    /// # Safety
    ///
    /// `x`: null or a live certificate.
    unsafe fn set_ref(slot: &mut *mut X509, x: *mut X509) -> c_int {
        if !x.is_null() {
            // SAFETY: live certificate (contract).
            if unsafe { X509_up_ref(x) } != 1 {
                return 0;
            }
        }
        // SAFETY: reference held by the context.
        unsafe { X509_free(core::mem::replace(slot, x)) };
        1
    }

    /// Sets the certificate and issuer (references taken).
    ///
    /// # Safety
    ///
    /// `cert`, `issuer`: null or live certificates.
    pub(crate) unsafe fn set_certs(&mut self, cert: *mut X509, issuer: *mut X509) {
        // SAFETY: contract of this function.
        unsafe { Self::set_ref(&mut self.cert, cert) };
        // SAFETY: contract of this function.
        unsafe { Self::set_ref(&mut self.issuer, issuer) };
    }
}

/// DER of a held certificate.
///
/// # Safety
///
/// `x`: null or a live certificate.
unsafe fn der_of(x: *mut X509) -> Option<Vec<u8>> {
    // SAFETY: (a)–(c) null or live (contract), read only.
    unsafe { x.as_ref() }.and_then(X509::encode)
}

/// Validates each SCT of `scts` against `ctx` (`SCT_validate` for each,
/// statuses recorded); 1 if all are valid, else 0.
///
/// # Safety
///
/// `scts`: elements are live `SCT`s, not used elsewhere during the call;
/// `ctx`: certificates and store live.
pub(crate) unsafe fn validate(scts: &[*mut Sct], ctx: &CtPolicyEvalCtx) -> c_int {
    // SAFETY: (a)–(c) null or a live store borrowed by the context.
    let logs = unsafe { store(ctx.store) }
        .map(CtLogStore::core_logs)
        .unwrap_or_default();
    // SAFETY: certificates held by the context.
    let cert = unsafe { der_of(ctx.cert) };
    // SAFETY: as above.
    let issuer_spki = unsafe { der_of(ctx.issuer) }.and_then(|d| {
        pki_x509::Certificate::parse(&d)
            .ok()
            .map(|c| c.spki.to_vec())
    });
    let verifier = cert.as_deref().and_then(|c| {
        core_ct::SctVerifier::new(c, issuer_spki.as_deref(), &logs, ctx.time_ms).ok()
    });
    let mut all = 1;
    for &p in scts {
        // SAFETY: (a)–(c) live `SCT` (contract), borrowed exclusively.
        let Some(s) = (unsafe { ffi::handle_mut(p) }) else {
            continue;
        };
        let entry = s.source.map_or(LogEntryType::X509, SctSource::entry_type);
        s.status = match &verifier {
            Some(v) => v.status_for(&s.sct, entry),
            None if !s.sct.is_v1() => SctStatus::UnknownVersion,
            None if !logs.iter().any(|l| l.id().as_slice() == s.sct.log_id()) => {
                SctStatus::UnknownLog
            }
            None => SctStatus::Unverified,
        };
        if s.status != SctStatus::Valid {
            all = 0;
        }
    }
    all
}

/// Shared reference to a policy context.
///
/// # Safety
///
/// `p`: null or a live context of this library.
unsafe fn pctx<'a>(p: *const CtPolicyEvalCtx) -> Option<&'a CtPolicyEvalCtx> {
    // SAFETY: (a) null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    unsafe { ffi::handle(p) }
}

/// Exclusive reference to a policy context.
///
/// # Safety
///
/// `p`: null or a live context of this library, not used elsewhere.
unsafe fn pctx_mut<'a>(p: *mut CtPolicyEvalCtx) -> Option<&'a mut CtPolicyEvalCtx> {
    // SAFETY: (a) null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) exclusive borrow (the C API forbids concurrent use).
    unsafe { ffi::handle_mut(p) }
}

/// `SCT_validate`: 1 valid, 0 not valid (status recorded), -1 error.
///
/// # Safety
///
/// `p`: null or a valid `SCT`; `ctx`: null or a valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SCT_validate(p: *mut Sct, ctx: *const CtPolicyEvalCtx) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: (a)–(c) null or a live context, read only.
        let Some(c) = (unsafe { pctx(ctx) }) else {
            return -1;
        };
        if p.is_null() {
            return -1;
        }
        // SAFETY: live `SCT` (contract), certificates held by `c`.
        unsafe { validate(&[p], c) }
    })
}

/// `SCT_LIST_validate`: 1 if every SCT is valid, else 0.
///
/// # Safety
///
/// `st`: null or a valid `STACK_OF(SCT)`; `ctx`: null or a valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SCT_LIST_validate(st: *const Stack, ctx: *mut CtPolicyEvalCtx) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: (a)–(c) null or a live context, read only.
        let Some(c) = (unsafe { pctx(ctx) }) else {
            return -1;
        };
        // SAFETY: (a)–(c) null or a live stack, read only.
        let items: Vec<*mut Sct> = unsafe { crate::stack::stack(st) }
            .map(|s| s.items().iter().map(|p| p.cast::<Sct>()).collect())
            .unwrap_or_default();
        // SAFETY: elements are live `SCT`s (contract).
        unsafe { validate(&items, c) }
    })
}

/// `CT_POLICY_EVAL_CTX_new`.
#[unsafe(no_mangle)]
pub extern "C" fn CT_POLICY_EVAL_CTX_new() -> *mut CtPolicyEvalCtx {
    ffi::guard(core::ptr::null_mut(), || {
        ffi::into_raw(CtPolicyEvalCtx::new())
    })
}

/// `CT_POLICY_EVAL_CTX_free`.
///
/// # Safety
///
/// `p`: null or a context of this library, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CT_POLICY_EVAL_CTX_free(p: *mut CtPolicyEvalCtx) {
    // SAFETY: (a)–(b) null or allocated by this library and not yet freed (C
    // contract); (c) ownership handed over.
    ffi::guard((), || unsafe { ffi::free(p) });
}

/// `CT_POLICY_EVAL_CTX_get0_cert`.
///
/// # Safety
///
/// `p`: null or a valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CT_POLICY_EVAL_CTX_get0_cert(p: *const CtPolicyEvalCtx) -> *mut X509 {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: see `pctx`.
        unsafe { pctx(p) }.map_or(core::ptr::null_mut(), |c| c.cert)
    })
}

/// `CT_POLICY_EVAL_CTX_set1_cert`.
///
/// # Safety
///
/// `p`: null or a valid context; `x`: null or a valid certificate.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CT_POLICY_EVAL_CTX_set1_cert(
    p: *mut CtPolicyEvalCtx,
    x: *mut X509,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: see `pctx_mut`.
        let Some(c) = (unsafe { pctx_mut(p) }) else {
            return 0;
        };
        // SAFETY: `x` null or live (contract).
        unsafe { CtPolicyEvalCtx::set_ref(&mut c.cert, x) }
    })
}

/// `CT_POLICY_EVAL_CTX_get0_issuer`.
///
/// # Safety
///
/// `p`: null or a valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CT_POLICY_EVAL_CTX_get0_issuer(p: *const CtPolicyEvalCtx) -> *mut X509 {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: see `pctx`.
        unsafe { pctx(p) }.map_or(core::ptr::null_mut(), |c| c.issuer)
    })
}

/// `CT_POLICY_EVAL_CTX_set1_issuer`.
///
/// # Safety
///
/// `p`: null or a valid context; `x`: null or a valid certificate.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CT_POLICY_EVAL_CTX_set1_issuer(
    p: *mut CtPolicyEvalCtx,
    x: *mut X509,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: see `pctx_mut`.
        let Some(c) = (unsafe { pctx_mut(p) }) else {
            return 0;
        };
        // SAFETY: `x` null or live (contract).
        unsafe { CtPolicyEvalCtx::set_ref(&mut c.issuer, x) }
    })
}

/// `CT_POLICY_EVAL_CTX_get0_log_store`.
///
/// # Safety
///
/// `p`: null or a valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CT_POLICY_EVAL_CTX_get0_log_store(
    p: *const CtPolicyEvalCtx,
) -> *const CtLogStore {
    ffi::guard(core::ptr::null(), || {
        // SAFETY: see `pctx`.
        unsafe { pctx(p) }.map_or(core::ptr::null(), |c| c.store)
    })
}

/// `CT_POLICY_EVAL_CTX_set_shared_CTLOG_STORE`: borrows `st` (must outlive
/// the context).
///
/// # Safety
///
/// `p`: null or a valid context; `st`: null or a store outliving it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CT_POLICY_EVAL_CTX_set_shared_CTLOG_STORE(
    p: *mut CtPolicyEvalCtx,
    st: *const CtLogStore,
) {
    ffi::guard((), || {
        // SAFETY: see `pctx_mut`.
        if let Some(c) = unsafe { pctx_mut(p) } {
            c.store = st;
        }
    });
}

/// `CT_POLICY_EVAL_CTX_get_time` (ms since the epoch).
///
/// # Safety
///
/// `p`: null or a valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CT_POLICY_EVAL_CTX_get_time(p: *const CtPolicyEvalCtx) -> u64 {
    // SAFETY: see `pctx`.
    ffi::guard(0, || unsafe { pctx(p) }.map_or(0, |c| c.time_ms))
}

/// `CT_POLICY_EVAL_CTX_set_time` (ms since the epoch).
///
/// # Safety
///
/// `p`: null or a valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CT_POLICY_EVAL_CTX_set_time(p: *mut CtPolicyEvalCtx, time_ms: u64) {
    ffi::guard((), || {
        // SAFETY: see `pctx_mut`.
        if let Some(c) = unsafe { pctx_mut(p) } {
            c.time_ms = time_ms;
        }
    });
}

/// Does the `STACK_OF(SCT)` `st` hold a valid SCT (`ct_strict`)?
///
/// # Safety
///
/// `st`: null or a stack of live `SCT`s.
pub(crate) unsafe fn any_valid(st: *const Stack) -> bool {
    // SAFETY: (a)–(c) null or a live stack, read only.
    unsafe { crate::stack::stack(st) }.is_some_and(|s| {
        s.items().iter().any(|&p| {
            // SAFETY: elements are live `SCT`s (contract).
            unsafe { sct(p.cast::<Sct>()) }.is_some_and(|x| x.status == SctStatus::Valid)
        })
    })
}
