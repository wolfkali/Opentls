//! Chain verification: `X509_STORE`, `X509_STORE_CTX`,
//! `X509_VERIFY_PARAM`, `X509_verify_cert`.
//!
//! Translation to `pki_x509::verify` (chain building, signatures,
//! dates, constraints, usages, policies, CRLs); same error codes
//! (`X509_V_ERR_*`), same texts, same `verify_cb(ok, ctx)` callback on
//! each anomaly and at each verified depth.
//!
//! DANE (decisions.md §1.32): a TLSA set attached by `libssl` (OpenSSL's
//! `X509_STORE_CTX_set0_dane`, internal here) is handed to `pki_x509`'s
//! verification, which follows OpenSSL's `dane_verify`; a raw public key
//! is then matched against the DANE-EE(3) SPKI(1) records
//! (`dane_verify_rpk`).
//!
//! The expected identity (`X509_VERIFY_PARAM_set1_host`, `_add1_host`, `_set1_email`,
//! `_set1_ip_asc`) is checked after the chain, following RFC 9525
//! (`pki_x509::hostname`: neither fallback to the subject nor partial wildcard).
//!
//! An `X509_STORE` is protected by its own lock (multiple readers),
//! like OpenSSL's; verification works on a copy of the store, so that a
//! callback can enrich it without deadlock.

use core::ffi::{c_char, c_int, c_long, c_uint, c_ulong, c_void};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::ffi::CString;
use std::path::Path;
use std::sync::{OnceLock, RwLock};

use pki_x509::hostname;
use pki_x509::verify::{Parallelism, Purpose, TrustStore, VerifyError, VerifyParams};

use crate::err::raise;
use crate::ffi;
use crate::stack::{Stack, new_stack, stack};
use crate::x509::{X509, X509_free, from_pki, x509};

/// Setting of a `VerifyFlags` flag.
type FlagSetter = fn(&mut pki_x509::verify::VerifyFlags, bool);

/// `X509_V_FLAG_*` and the corresponding `VerifyFlags` field.
const FLAGS: &[(c_ulong, FlagSetter)] = &[
    (0x4, |f, v| f.crl_check = v),
    (0x8, |f, v| f.crl_check_all = v),
    (0x10, |f, v| f.ignore_critical = v),
    (0x20, |f, v| f.x509_strict = v),
    (0x80, |f, v| f.policy_check = v),
    (0x100, |f, v| f.explicit_policy = v),
    (0x200, |f, v| f.inhibit_any = v),
    (0x400, |f, v| f.inhibit_map = v),
    (0x800, |f, v| f.notify_policy = v),
    (0x1000, |f, v| f.extended_crl_support = v),
    (0x2000, |f, v| f.use_deltas = v),
    (0x4000, |f, v| f.check_ss_signature = v),
    (0x8000, |f, v| f.trusted_first = v),
    (0x8_0000, |f, v| f.partial_chain = v),
    (0x10_0000, |f, v| f.no_alt_chains = v),
    (0x20_0000, |f, v| f.no_check_time = v),
];

/// `X509_V_FLAG_USE_CHECK_TIME`.
const FLAG_USE_CHECK_TIME: c_ulong = 0x2;
/// `X509_V_ERR_HOSTNAME_MISMATCH`.
const ERR_HOSTNAME_MISMATCH: c_int = 62;
/// `X509_V_ERR_EMAIL_MISMATCH`.
const ERR_EMAIL_MISMATCH: c_int = 63;
/// `X509_V_ERR_IP_ADDRESS_MISMATCH`.
const ERR_IP_ADDRESS_MISMATCH: c_int = 64;
/// `X509_R_NO_CERT_SET_FOR_US_TO_VERIFY`.
const X509_R_NO_CERT_SET_FOR_US_TO_VERIFY: c_int = 105;
/// `ERR_LIB_X509`.
const LIB_X509: c_int = 11;

/// Verification callback (`X509_STORE_CTX_verify_cb`).
pub type VerifyCb = Option<unsafe extern "C" fn(c_int, *mut StoreCtx) -> c_int>;

// ---------------------------------------------------------------------------
// X509_VERIFY_PARAM
// ---------------------------------------------------------------------------

/// `X509_VERIFY_PARAM`.
#[derive(Clone)]
pub struct Param {
    /// `pki-x509` parameters.
    params: VerifyParams,
    /// `X509_V_FLAG_*` set.
    flags: c_ulong,
    /// Expected host name.
    host: Option<Vec<u8>>,
    /// Further accepted host names (`X509_VERIFY_PARAM_add1_host`), after
    /// `host`; cleared with it by `X509_VERIFY_PARAM_set1_host`.
    more_hosts: Vec<Vec<u8>>,
    /// `X509_check_host` flags.
    hostflags: c_uint,
    /// Expected email address.
    email: Option<Vec<u8>>,
    /// Expected IP address (4 or 16 bytes).
    ip: Option<Vec<u8>>,
    /// DNS name of the certificate that matched `host` during the last
    /// verification (`X509_VERIFY_PARAM_get0_peername`, read by
    /// `SSL_get0_peername`); not inherited by `param_overlay`.
    peername: Option<Vec<u8>>,
}

impl Default for Param {
    fn default() -> Self {
        Self {
            // OpenSSL has no setting for parallel chain verification: the
            // C ABI keeps its sequential behaviour (no helper thread inside
            // `X509_verify_cert` or `SSL_do_handshake`, decisions.md §1.37).
            params: VerifyParams {
                parallelism: Parallelism::Sequential,
                ..VerifyParams::default()
            },
            flags: 0,
            host: None,
            more_hosts: Vec::new(),
            hostflags: 0,
            email: None,
            ip: None,
            peername: None,
        }
    }
}

impl Param {
    /// Reference time of `X509_check_certificate_times`: the parameter's
    /// time if `X509_V_FLAG_USE_CHECK_TIME` is set, otherwise `None` (now).
    pub(crate) fn check_time(&self) -> Option<i64> {
        if self.flags & FLAG_USE_CHECK_TIME == 0 {
            return None;
        }
        self.params.time.map(|t| t.unix())
    }

    /// `X509_check_host` flags (`X509_VERIFY_PARAM_get_hostflags`).
    pub(crate) const fn hostflags(&self) -> c_uint {
        self.hostflags
    }

    /// Certificate DNS name matched by the last host check, if any.
    pub(crate) fn peername(&self) -> Option<&[u8]> {
        self.peername.as_deref()
    }

    /// Expected IP address (`X509_VERIFY_PARAM_set1_ip`; `None` clears it).
    pub(crate) fn set_ip(&mut self, ip: Option<Vec<u8>>) {
        self.ip = ip;
    }

    /// Applies `X509_V_FLAG_*` (`on`: set, otherwise clear).
    fn apply_flags(&mut self, flags: c_ulong, on: bool) {
        for (bit, set) in FLAGS {
            if flags & bit != 0 {
                set(&mut self.params.flags, on);
            }
        }
        if on {
            self.flags |= flags;
        } else {
            self.flags &= !flags;
        }
    }
}

/// Copy of `src` (fresh parameters if `src` is null), for `libssl`
/// (`SSL_CTX_get0_param`, `SSL_get0_param`).
///
/// # Safety
///
/// `src`: null or valid parameters.
pub(crate) unsafe fn param_dup(src: *const Param) -> *mut Param {
    // SAFETY: (a)–(c) null or valid parameters (contract), read only.
    let p = unsafe { src.as_ref() }.cloned().unwrap_or_default();
    ffi::into_raw(p)
}

/// Applies the settings of `src` that differ from the defaults onto `dst`
/// (`X509_VERIFY_PARAM_inherit` used by `libssl` before verifying a peer):
/// flags added, host / e-mail / IP / host flags / depth / purpose / time
/// replaced when `src` sets them.
///
/// # Safety
///
/// `dst`: null or valid parameters with no other access; `src`: null or
/// valid parameters, distinct from `dst`.
pub(crate) unsafe fn param_overlay(dst: *mut Param, src: *const Param) {
    // SAFETY: (a)–(c) contract: null or valid, distinct objects.
    let (Some(d), Some(s)) = (unsafe { param(dst) }, unsafe { src.as_ref() }) else {
        return;
    };
    let def = VerifyParams::default();
    if s.flags != 0 {
        d.apply_flags(s.flags, true);
    }
    if s.host.is_some() {
        d.host.clone_from(&s.host);
        d.more_hosts.clone_from(&s.more_hosts);
    }
    if s.email.is_some() {
        d.email.clone_from(&s.email);
    }
    if s.ip.is_some() {
        d.ip.clone_from(&s.ip);
    }
    if s.hostflags != 0 {
        d.hostflags = s.hostflags;
    }
    if s.params.depth != def.depth {
        d.params.depth = s.params.depth;
    }
    if s.params.purpose.is_some() {
        d.params.purpose = s.params.purpose;
    }
    if s.params.time.is_some() {
        d.params.time.clone_from(&s.params.time);
    }
}

/// `X509_VERIFY_PARAM *` → `&mut Param`.
///
/// # Safety
///
/// `p`: null or valid parameters, exclusive during `'a`.
pub(crate) unsafe fn param<'a>(p: *mut Param) -> Option<&'a mut Param> {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) exclusive borrow for the call (the C API forbids concurrent
    // use of one object).
    unsafe { p.as_mut() }
}

/// `X509_VERIFY_PARAM_new`.
#[unsafe(no_mangle)]
pub extern "C" fn X509_VERIFY_PARAM_new() -> *mut Param {
    ffi::guard(core::ptr::null_mut(), || ffi::into_raw(Param::default()))
}

/// `X509_VERIFY_PARAM_free`.
///
/// # Safety
///
/// `p`: null or parameters created by `X509_VERIFY_PARAM_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_VERIFY_PARAM_free(p: *mut Param) {
    // SAFETY: (a)–(b) `p`: null or allocated by the matching constructor and
    // not yet freed (C contract); (c) ownership handed over, not used
    // afterwards.
    ffi::guard((), || unsafe { ffi::free(p) });
}

/// `X509_VERIFY_PARAM_set_flags`.
///
/// # Safety
///
/// `p`: valid parameters.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_VERIFY_PARAM_set_flags(p: *mut Param, flags: c_ulong) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `param`.
        unsafe { param(p) }.map_or(0, |p| {
            p.apply_flags(flags, true);
            1
        })
    })
}

/// `X509_VERIFY_PARAM_clear_flags`.
///
/// # Safety
///
/// `p`: valid parameters.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_VERIFY_PARAM_clear_flags(p: *mut Param, flags: c_ulong) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `param`.
        unsafe { param(p) }.map_or(0, |p| {
            p.apply_flags(flags, false);
            1
        })
    })
}

/// `X509_VERIFY_PARAM_get_flags`.
///
/// # Safety
///
/// `p`: valid parameters.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_VERIFY_PARAM_get_flags(p: *const Param) -> c_ulong {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { p.as_ref() }.map_or(0, |p| p.flags)
    })
}

/// `X509_VERIFY_PARAM_set_depth`.
///
/// # Safety
///
/// `p`: valid parameters.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_VERIFY_PARAM_set_depth(p: *mut Param, depth: c_int) {
    crate::ffi::guard((), || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `param`.
        if let Some(p) = unsafe { param(p) } {
            p.params.depth = u32::try_from(depth).unwrap_or(0);
        }
    })
}

/// `X509_VERIFY_PARAM_set_time` (and `X509_V_FLAG_USE_CHECK_TIME`).
///
/// # Safety
///
/// `p`: valid parameters.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_VERIFY_PARAM_set_time(p: *mut Param, t: i64) {
    crate::ffi::guard((), || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `param`.
        if let Some(p) = unsafe { param(p) } {
            set_time(p, t);
        }
    })
}

/// `X509_VERIFY_PARAM_set_purpose` (`X509_PURPOSE_*`, 1 to 10).
///
/// # Safety
///
/// `p`: valid parameters.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_VERIFY_PARAM_set_purpose(p: *mut Param, purpose: c_int) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `param`.
        unsafe { param(p) }.map_or(0, |p| set_purpose(p, purpose))
    })
}

/// Verified purpose (`X509_PURPOSE_*`, 1 to 10).
fn set_purpose(p: &mut Param, purpose: c_int) -> c_int {
    let Some(pu) = usize::try_from(purpose - 1)
        .ok()
        .and_then(|i| Purpose::ALL.get(i).copied())
    else {
        raise!(LIB_X509, 121, c"X509_VERIFY_PARAM_set_purpose");
        return 0;
    };
    p.params.purpose = Some(pu);
    1
}

/// Verification time.
fn set_time(p: &mut Param, t: i64) {
    p.params.time = formats_store::der::Time::from_unix(t).ok();
    p.flags |= FLAG_USE_CHECK_TIME;
}

/// `X509_VERIFY_PARAM_set1_host` (replaces the list; `name` null: empty).
///
/// # Safety
///
/// `p`: valid parameters; `name`: null or `namelen` bytes (C string if
/// 0).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_VERIFY_PARAM_set1_host(
    p: *mut Param,
    name: *const c_char,
    namelen: usize,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `param`.
        let Some(p) = (unsafe { param(p) }) else {
            return 0;
        };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `text`.
        p.host = unsafe { text(name, namelen) }.filter(|h| !h.is_empty());
        p.more_hosts.clear();
        1
    })
}

/// `X509_VERIFY_PARAM_add1_host`: one more accepted host name (`name`
/// null or empty: nothing added, success).
///
/// # Safety
///
/// As [`X509_VERIFY_PARAM_set1_host`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_VERIFY_PARAM_add1_host(
    p: *mut Param,
    name: *const c_char,
    namelen: usize,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `param`.
        let Some(p) = (unsafe { param(p) }) else {
            return 0;
        };
        // SAFETY: (a)–(c) as above, for `text`.
        let Some(h) = (unsafe { text(name, namelen) }).filter(|h| !h.is_empty()) else {
            return 1;
        };
        if p.host.is_none() {
            p.host = Some(h);
        } else {
            p.more_hosts.push(h);
        }
        1
    })
}

/// `X509_VERIFY_PARAM_set_hostflags`.
///
/// # Safety
///
/// `p`: valid parameters.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_VERIFY_PARAM_set_hostflags(p: *mut Param, flags: c_uint) {
    crate::ffi::guard((), || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `param`.
        if let Some(p) = unsafe { param(p) } {
            p.hostflags = flags;
        }
    })
}

/// `X509_VERIFY_PARAM_set1_email`.
///
/// # Safety
///
/// See [`X509_VERIFY_PARAM_set1_host`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_VERIFY_PARAM_set1_email(
    p: *mut Param,
    email: *const c_char,
    len: usize,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `param`.
        let Some(p) = (unsafe { param(p) }) else {
            return 0;
        };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `text`.
        p.email = unsafe { text(email, len) };
        1
    })
}

/// `X509_VERIFY_PARAM_set1_ip_asc`.
///
/// # Safety
///
/// `p`: valid parameters; `ipasc`: null or valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_VERIFY_PARAM_set1_ip_asc(
    p: *mut Param,
    ipasc: *const c_char,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `param`.
        let Some(p) = (unsafe { param(p) }) else {
            return 0;
        };
        // SAFETY: bounded C string (contract).
        let Some(ip) = (unsafe { ffi::cstr(ipasc) }).and_then(hostname::parse_ip) else {
            return 0;
        };
        p.ip = Some(ip);
        1
    })
}

/// Text of a parameter (`len` 0: C string); `None` if `s` is null.
///
/// # Safety
///
/// `s`: null or `len` readable bytes (C string if 0).
unsafe fn text(s: *const c_char, len: usize) -> Option<Vec<u8>> {
    if s.is_null() {
        return None;
    }
    let b = if len == 0 {
        // SAFETY: bounded C string (contract).
        unsafe { ffi::cstr(s) }?
    } else {
        // SAFETY: `len` readable bytes (contract).
        unsafe { ffi::bytes(s.cast(), len) }?
    };
    Some(b.to_vec())
}

// ---------------------------------------------------------------------------
// X509_STORE
// ---------------------------------------------------------------------------

/// `X509_STORE`.
pub struct Store {
    /// References.
    refs: AtomicU32,
    /// Trust store and added certificates (references held).
    pub(crate) inner: RwLock<StoreInner>,
    /// Trust generation: derived from the content of the anchors and CRLs
    /// ([`content_generation`]), recomputed on each change. A TLS session
    /// verified under another generation is not resumed (decisions.md
    /// §1.22); one saved by another process with the same trust is.
    generation: AtomicU64,
}

/// Generation of a trust store content: the first 8 bytes of its
/// fingerprint (never 0, the "no generation" value).
fn content_generation(t: &TrustStore) -> u64 {
    let f = t.fingerprint().unwrap_or([0xff; 32]);
    let mut b = [0u8; 8];
    for (o, x) in b.iter_mut().zip(&f) {
        *o = *x;
    }
    u64::from_be_bytes(b).max(1)
}

/// Current trust generation of a store (0 for a null pointer).
///
/// # Safety
///
/// `v`: null or valid store.
pub(crate) unsafe fn store_generation(v: *const Store) -> u64 {
    // SAFETY: (a)–(c) the pointer comes unchanged from this function's
    // caller, whose `# Safety` contract covers that of `store`.
    unsafe { store(v) }.map_or(0, |s| s.generation.load(Ordering::Relaxed))
}

/// Content of an `X509_STORE`.
pub(crate) struct StoreInner {
    /// `pki-x509` store.
    pub(crate) trust: TrustStore,
    /// Certificates added by `X509_STORE_add_cert` (one reference
    /// each).
    pub(crate) certs: Vec<*mut X509>,
    /// Lookups of `X509_STORE_add_lookup` (owned by the store).
    #[allow(clippy::vec_box)]
    pub(crate) lookups: Vec<Box<crate::x509_lookup::Lookup>>,
    /// Default parameters of the contexts.
    param: Param,
    /// Default callback of the contexts.
    verify_cb: VerifyCb,
}

// SAFETY: the pointers in `certs` designate immutable certificates,
// counted by atomic references; access to the rest goes through the lock.
unsafe impl Send for StoreInner {}
// SAFETY: shared access only reads `trust`, `param`, `verify_cb` and the
// immutable certificates behind `certs` (atomic reference counts); every
// mutation goes through the store's lock.
unsafe impl Sync for StoreInner {}

impl Drop for Store {
    fn drop(&mut self) {
        if let Ok(inner) = self.inner.get_mut() {
            for &c in &inner.certs {
                // SAFETY: reference held by the store.
                unsafe { X509_free(c) };
            }
        }
    }
}

/// `X509_STORE *` → `&Store`.
///
/// # Safety
///
/// `p`: null or valid store during `'a`.
pub(crate) unsafe fn store<'a>(p: *const Store) -> Option<&'a Store> {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    unsafe { p.as_ref() }
}

/// `X509_STORE_new`.
#[unsafe(no_mangle)]
pub extern "C" fn X509_STORE_new() -> *mut Store {
    ffi::guard(core::ptr::null_mut(), || {
        ffi::into_raw(Store {
            refs: AtomicU32::new(1),
            inner: RwLock::new(StoreInner {
                trust: TrustStore::new(),
                certs: Vec::new(),
                lookups: Vec::new(),
                param: Param::default(),
                verify_cb: None,
            }),
            generation: AtomicU64::new(content_generation(&TrustStore::new())),
        })
    })
}

/// `X509_STORE_free`.
///
/// # Safety
///
/// `v`: null or store of which the caller hands over a reference.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_STORE_free(v: *mut Store) {
    ffi::guard((), || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `store`.
        let Some(s) = (unsafe { store(v) }) else {
            return;
        };
        if s.refs.fetch_sub(1, Ordering::AcqRel) == 1 {
            // SAFETY: last reference.
            unsafe { ffi::free(v) };
        }
    });
}

/// `X509_STORE_up_ref`.
///
/// # Safety
///
/// `v`: valid store.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_STORE_up_ref(v: *mut Store) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `store`.
        unsafe { store(v) }.map_or(0, |s| {
            s.refs.fetch_add(1, Ordering::AcqRel);
            1
        })
    })
}

/// Applies `f` to the store's content (write lock).
///
/// # Safety
///
/// `v`: null or valid store.
unsafe fn with_store<R>(v: *mut Store, fail: R, f: impl FnOnce(&mut StoreInner) -> R) -> R {
    // SAFETY: (a)–(c) the pointer arguments come unchanged from this function's
    // caller: its `# Safety` contract (pointers null or valid for their
    // lengths, exclusive access for the call) covers that of `store`.
    let Some(s) = (unsafe { store(v) }) else {
        return fail;
    };
    match s.inner.write() {
        Ok(mut g) => f(&mut g),
        Err(_) => fail,
    }
}

/// Applies `f` to the store's anchors and default verification parameters
/// (read lock; `None` for a null or poisoned store): `OCSP_basic_verify`.
///
/// # Safety
///
/// `v`: null or valid store.
pub(crate) unsafe fn with_trust<R>(
    v: *const Store,
    f: impl FnOnce(&TrustStore, &VerifyParams) -> R,
) -> Option<R> {
    // SAFETY: (a)–(c) the pointer comes unchanged from this function's
    // caller, whose `# Safety` contract covers that of `store`.
    let s = unsafe { store(v) }?;
    let g = s.inner.read().ok()?;
    Some(f(&g.trust, &g.param.params))
}

/// Like [`with_store`], then renews the store's trust generation (anchors
/// or CRLs changed).
///
/// # Safety
///
/// `v`: null or valid store.
pub(crate) unsafe fn with_store_changed<R>(
    v: *mut Store,
    fail: R,
    f: impl FnOnce(&mut StoreInner) -> R,
) -> R {
    // SAFETY: (a)–(c) the pointer comes unchanged from this function's
    // caller, whose `# Safety` contract covers that of `with_store`.
    let r = unsafe { with_store(v, fail, f) };
    // SAFETY: as above, for `store`.
    if let Some(s) = unsafe { store(v) }
        && let Ok(g) = s.inner.read()
    {
        s.generation
            .store(content_generation(&g.trust), Ordering::Relaxed);
    }
    r
}

/// `X509_STORE_add_cert` (duplicates ignored). A certificate whose subject
/// name has no canonical form (unusable for chain building) is refused
/// with `ERR_R_PASSED_INVALID_ARGUMENT` instead of being kept silently.
///
/// # Safety
///
/// `v`: valid store; `x`: valid certificate.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_STORE_add_cert(v: *mut Store, x: *mut X509) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `x`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(c) = (unsafe { x509(x) }) else {
            raise!(LIB_X509, 0x80000 | 258, c"X509_STORE_add_cert");
            return 0;
        };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `with_store`.
        unsafe {
            with_store_changed(v, 0, |s| {
                if let Some(p) = c.pki()
                    && s.trust.try_add(p).is_err()
                {
                    raise!(LIB_X509, 0x80000 | 262, c"X509_STORE_add_cert");
                    return 0;
                }
                c.up_ref();
                s.certs.push(x);
                1
            })
        }
    })
}

/// `X509_STORE_add_crl` (duplicates ignored, 1): the CRL is used by the
/// `X509_V_FLAG_CRL_CHECK(_ALL)` checks. A CRL whose issuer name has no
/// canonical form is refused with `ERR_R_PASSED_INVALID_ARGUMENT`.
///
/// # Safety
///
/// `v`: valid store; `x`: null or valid CRL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_STORE_add_crl(v: *mut Store, x: *mut crate::crl::X509Crl) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) `x`: null or a live CRL (C contract), shared
        // borrow.
        let Some(c) = (unsafe { crate::crl::crl(x) }) else {
            return 0;
        };
        let Ok(owned) = pki_x509::Crl::from_der(c.der().to_vec()) else {
            return 0;
        };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `with_store_changed`.
        unsafe {
            with_store_changed(v, 0, |s| match s.trust.try_add_crl(owned) {
                Ok(_) => 1,
                Err(_) => {
                    raise!(LIB_X509, 0x80000 | 262, c"X509_STORE_add_crl");
                    0
                }
            })
        }
    })
}

/// `X509_STORE_load_file`: PEM certificates and CRLs from a file.
///
/// # Safety
///
/// `v`: valid store; `file`: valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_STORE_load_file(v: *mut Store, file: *const c_char) -> c_int {
    ffi::guard(0, || {
        // SAFETY: bounded C string (contract).
        let Some(f) = (unsafe { ffi::cstr_utf8(file) }) else {
            return 0;
        };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `with_store`.
        unsafe {
            with_store_changed(v, 0, |s| match s.trust.load_file(Path::new(f)) {
                Ok(n) if n > 0 => 1,
                _ => {
                    raise!(LIB_X509, 0x80000 | 2, c"X509_load_cert_crl_file_ex");
                    0
                }
            })
        }
    })
}

/// `X509_STORE_load_path`: hashed directory (`CApath`).
///
/// # Safety
///
/// `v`: valid store; `dir`: valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_STORE_load_path(v: *mut Store, dir: *const c_char) -> c_int {
    ffi::guard(0, || {
        // SAFETY: bounded C string (contract).
        let Some(d) = (unsafe { ffi::cstr_utf8(dir) }) else {
            return 0;
        };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `with_store`.
        unsafe {
            with_store_changed(v, 0, |s| {
                s.trust.add_dir(Path::new(d));
                1
            })
        }
    })
}

/// `X509_STORE_load_locations`.
///
/// # Safety
///
/// `v`: valid store; `file`, `dir`: null or valid C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_STORE_load_locations(
    v: *mut Store,
    file: *const c_char,
    dir: *const c_char,
) -> c_int {
    crate::ffi::guard(0, || {
        if file.is_null() && dir.is_null() {
            return 0;
        }
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `X509_STORE_load_file`.
        if !file.is_null() && unsafe { X509_STORE_load_file(v, file) } != 1 {
            return 0;
        }
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `X509_STORE_load_path`.
        if !dir.is_null() && unsafe { X509_STORE_load_path(v, dir) } != 1 {
            return 0;
        }
        1
    })
}

/// `X509_STORE_set_flags`.
///
/// # Safety
///
/// `v`: valid store.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_STORE_set_flags(v: *mut Store, flags: c_ulong) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `with_store`.
        unsafe {
            with_store(v, 0, |s| {
                s.param.apply_flags(flags, true);
                1
            })
        }
    })
}

/// `X509_STORE_set_depth`.
///
/// # Safety
///
/// `v`: valid store.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_STORE_set_depth(v: *mut Store, depth: c_int) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `with_store`.
        unsafe {
            with_store(v, 0, |s| {
                s.param.params.depth = u32::try_from(depth).unwrap_or(0);
                1
            })
        }
    })
}

/// `X509_STORE_set_purpose`.
///
/// # Safety
///
/// `v`: valid store.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_STORE_set_purpose(v: *mut Store, purpose: c_int) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `with_store`.
        unsafe { with_store(v, 0, |s| set_purpose(&mut s.param, purpose)) }
    })
}

/// `X509_STORE_set_verify_cb`.
///
/// # Safety
///
/// `v`: valid store; `cb`: valid or null callback.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_STORE_set_verify_cb(v: *mut Store, cb: VerifyCb) {
    crate::ffi::guard((), || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `with_store`.
        unsafe { with_store(v, (), |s| s.verify_cb = cb) }
    })
}

// ---------------------------------------------------------------------------
// X509_STORE_CTX
// ---------------------------------------------------------------------------

/// `X509_STORE_CTX`.
pub struct StoreCtx {
    /// Store (one reference).
    pub(crate) store: *mut Store,
    /// Certificate to verify (one reference).
    cert: *mut X509,
    /// Untrusted certificates (caller's stack, not owned).
    untrusted: *const Stack,
    /// Parameters.
    param: Param,
    /// Callback.
    verify_cb: VerifyCb,
    /// Current error.
    error: c_int,
    /// Depth of the error.
    error_depth: c_int,
    /// Current certificate (not owned: element of `chain` or of the pool).
    pub(crate) current: *mut X509,
    /// Issuer of `current` during the callback (not owned; null outside
    /// `X509_verify_cert`, `X509_STORE_CTX_get0_current_issuer`).
    pub(crate) current_issuer: *mut X509,
    /// Built chain (stack owning one reference per certificate).
    pub(crate) chain: *mut Stack,
    /// Certificates created during verification (one reference each).
    extra: Vec<*mut X509>,
    /// Application data (`X509_STORE_CTX_set_ex_data`; libssl puts the
    /// verified `SSL *` there).
    ex: crate::ex_data::Attached,
    /// Raw public key to verify instead of a certificate (RFC 7250,
    /// `X509_STORE_CTX_init_rpk`; borrowed, as OpenSSL).
    rpk: *mut crate::pkey::EvpPkey,
    /// TLSA records of the peer (set by `libssl`, OpenSSL's
    /// `X509_STORE_CTX_set0_dane`); never empty when present.
    pub(crate) dane: Option<std::sync::Arc<pki_x509::dane::Dane>>,
    /// DANE match of the last verification (`mdpth`, `mtlsa`, `mcert`).
    pub(crate) dane_match: Option<pki_x509::dane::DaneMatch>,
}

impl StoreCtx {
    /// Empty context.
    fn new() -> Self {
        Self {
            store: core::ptr::null_mut(),
            cert: core::ptr::null_mut(),
            untrusted: core::ptr::null(),
            param: Param::default(),
            verify_cb: None,
            error: 0,
            error_depth: 0,
            current: core::ptr::null_mut(),
            current_issuer: core::ptr::null_mut(),
            chain: core::ptr::null_mut(),
            extra: Vec::new(),
            ex: crate::ex_data::Attached::empty(crate::ex_data::CLASS_X509_STORE_CTX),
            rpk: core::ptr::null_mut(),
            dane: None,
            dane_match: None,
        }
    }

    /// Gives back all references (`X509_STORE_CTX_cleanup`).
    fn cleanup(&mut self) {
        self.clear_chain();
        // SAFETY: references held by the context.
        unsafe { X509_free(self.cert) };
        // SAFETY: (a)–(b) `self.store`: null or allocated by the matching
        // constructor and not yet freed (C contract); (c) ownership handed
        // over, not used afterwards.
        unsafe { X509_STORE_free(self.store) };
        self.cert = core::ptr::null_mut();
        self.store = core::ptr::null_mut();
        self.untrusted = core::ptr::null();
        self.rpk = core::ptr::null_mut();
        self.dane = None;
    }

    /// Frees the built chain.
    fn clear_chain(&mut self) {
        // SAFETY: owned stack (references held), freed once.
        unsafe { free_x509_stack(self.chain) };
        self.chain = core::ptr::null_mut();
        for &x in &self.extra {
            // SAFETY: references held by the context.
            unsafe { X509_free(x) };
        }
        self.extra.clear();
        self.current = core::ptr::null_mut();
        self.current_issuer = core::ptr::null_mut();
    }
}

impl Drop for StoreCtx {
    fn drop(&mut self) {
        self.cleanup();
    }
}

/// Frees a stack of owned certificates.
///
/// # Safety
///
/// `st`: null or stack each element of which is a held reference.
unsafe fn free_x509_stack(st: *mut Stack) {
    // SAFETY: (a) `st`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    if let Some(s) = unsafe { stack(st) } {
        for &p in s.items() {
            // SAFETY: reference held (contract).
            unsafe { X509_free(p.cast()) };
        }
    }
    // SAFETY: stack created by OpenTLS.
    unsafe { crate::stack::OPENSSL_sk_free(st) };
}

/// `X509_STORE_CTX *` → `&mut StoreCtx`.
///
/// # Safety
///
/// `p`: null or valid context, exclusive during `'a`.
pub(crate) unsafe fn ctx<'a>(p: *mut StoreCtx) -> Option<&'a mut StoreCtx> {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) exclusive borrow for the call (the C API forbids concurrent
    // use of one object).
    unsafe { p.as_mut() }
}

/// `X509_STORE_CTX_new`.
#[unsafe(no_mangle)]
pub extern "C" fn X509_STORE_CTX_new() -> *mut StoreCtx {
    ffi::guard(core::ptr::null_mut(), || {
        let p = ffi::into_raw(StoreCtx::new());
        // SAFETY: fresh context; application `new_func` callbacks.
        if let Some(c) = unsafe { p.as_mut() } {
            c.ex.created(p.cast());
        }
        p
    })
}

/// `X509_STORE_CTX_set_ex_data`.
///
/// # Safety
///
/// `c`: null or valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_STORE_CTX_set_ex_data(
    c: *mut StoreCtx,
    idx: c_int,
    v: *mut c_void,
) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        unsafe { c.as_mut() }.map_or(0, |c| c.ex.set(idx, v))
    })
}

/// `X509_STORE_CTX_get_ex_data`.
///
/// # Safety
///
/// `c`: null or valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_STORE_CTX_get_ex_data(c: *const StoreCtx, idx: c_int) -> *mut c_void {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { c.as_ref() }.map_or(core::ptr::null_mut(), |c| c.ex.get(idx))
    })
}

/// `X509_STORE_CTX_free`.
///
/// # Safety
///
/// `c`: null or valid context, no longer used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_STORE_CTX_free(c: *mut StoreCtx) {
    ffi::guard((), || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if let Some(x) = unsafe { c.as_mut() } {
            x.ex.release(c.cast());
        }
        // SAFETY: (a)–(b) `c`: null or allocated by the matching constructor
        // and not yet freed (C contract); (c) ownership handed over, not used
        // afterwards.
        unsafe { ffi::free(c) }
    });
}

/// `X509_STORE_CTX_init`: store, certificate and untrusted stack
/// (kept by address, like OpenSSL).
///
/// # Safety
///
/// `c`: valid context; `st`: null or valid store; `x`: null or
/// valid certificate; `chain`: null or stack alive until the
/// verification.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_STORE_CTX_init(
    c: *mut StoreCtx,
    st: *mut Store,
    x: *mut X509,
    chain: *mut Stack,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(c) = (unsafe { ctx(c) }) else {
            return 0;
        };
        c.cleanup();
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `store`.
        if let Some(s) = unsafe { store(st) } {
            s.refs.fetch_add(1, Ordering::AcqRel);
            if let Ok(g) = s.inner.read() {
                c.param = g.param.clone();
                c.verify_cb = g.verify_cb;
            }
        }
        // SAFETY: (a) `x`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        if let Some(cert) = unsafe { x509(x) } {
            cert.up_ref();
        }
        c.store = st;
        c.cert = x;
        c.untrusted = chain;
        c.error = 0;
        c.error_depth = 0;
        1
    })
}

/// `X509_STORE_CTX_cleanup`.
///
/// # Safety
///
/// `c`: valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_STORE_CTX_cleanup(c: *mut StoreCtx) {
    crate::ffi::guard((), || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if let Some(c) = unsafe { ctx(c) } {
            c.cleanup();
        }
    })
}

/// Declares the context accessors.
macro_rules! ctx_getter {
    ($($(#[$d:meta])* $name:ident -> $t:ty, $fail:expr, |$c:ident| $e:expr;)+) => {$(
        $(#[$d])*
        ///
        /// # Safety
        ///
        /// `c`: null or valid context.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(c: *mut StoreCtx) -> $t {
            crate::ffi::guard($fail, || {
                // SAFETY: (a) `c`: null (gives `None`) or a live object handed
                // out by this library (C contract), aligned by its `Box`; (b)
                // valid for the whole object; (c) shared borrow, no write to it
                // during the call.
                unsafe { c.as_ref() }.map_or($fail, |$c| $e)
            })
        }
    )+};
}

ctx_getter! {
    /// `X509_STORE_CTX_get_error`.
    X509_STORE_CTX_get_error -> c_int, 0, |c| c.error;
    /// `X509_STORE_CTX_get_error_depth`.
    X509_STORE_CTX_get_error_depth -> c_int, 0, |c| c.error_depth;
    /// `X509_STORE_CTX_get_current_cert`.
    X509_STORE_CTX_get_current_cert -> *mut X509, core::ptr::null_mut(), |c| c.current;
    /// `X509_STORE_CTX_get0_cert`.
    X509_STORE_CTX_get0_cert -> *mut X509, core::ptr::null_mut(), |c| c.cert;
    /// `X509_STORE_CTX_get0_chain` (built chain, internal).
    X509_STORE_CTX_get0_chain -> *mut Stack, core::ptr::null_mut(), |c| c.chain;
    /// `X509_STORE_CTX_get0_store`.
    X509_STORE_CTX_get0_store -> *mut Store, core::ptr::null_mut(), |c| c.store;
    /// `X509_STORE_CTX_get0_param`.
    X509_STORE_CTX_get0_param -> *mut Param, core::ptr::null_mut(), |c| core::ptr::from_ref(&c.param).cast_mut();
}

/// `X509_STORE_CTX_set_error`.
///
/// # Safety
///
/// `c`: valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_STORE_CTX_set_error(c: *mut StoreCtx, e: c_int) {
    crate::ffi::guard((), || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if let Some(c) = unsafe { ctx(c) } {
            c.error = e;
        }
    })
}

/// `X509_STORE_CTX_set_verify_cb`.
///
/// # Safety
///
/// `c`: valid context; `cb`: valid or null callback.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_STORE_CTX_set_verify_cb(c: *mut StoreCtx, cb: VerifyCb) {
    crate::ffi::guard((), || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if let Some(c) = unsafe { ctx(c) } {
            c.verify_cb = cb;
        }
    })
}

/// `X509_STORE_CTX_set_flags`.
///
/// # Safety
///
/// `c`: valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_STORE_CTX_set_flags(c: *mut StoreCtx, flags: c_ulong) {
    crate::ffi::guard((), || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if let Some(c) = unsafe { ctx(c) } {
            c.param.apply_flags(flags, true);
        }
    })
}

/// `X509_STORE_CTX_set_time`.
///
/// # Safety
///
/// `c`: valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_STORE_CTX_set_time(c: *mut StoreCtx, _flags: c_ulong, t: i64) {
    crate::ffi::guard((), || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if let Some(c) = unsafe { ctx(c) } {
            set_time(&mut c.param, t);
        }
    })
}

/// `X509_STORE_CTX_set_depth`.
///
/// # Safety
///
/// `c`: valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_STORE_CTX_set_depth(c: *mut StoreCtx, depth: c_int) {
    crate::ffi::guard((), || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if let Some(c) = unsafe { ctx(c) } {
            c.param.params.depth = u32::try_from(depth).unwrap_or(0);
        }
    })
}

/// `X509_STORE_CTX_set_purpose`.
///
/// # Safety
///
/// `c`: valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_STORE_CTX_set_purpose(c: *mut StoreCtx, purpose: c_int) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        unsafe { ctx(c) }.map_or(0, |c| set_purpose(&mut c.param, purpose))
    })
}

/// `X509_STORE_CTX_get1_chain`: copy of the chain (one reference per
/// certificate).
///
/// # Safety
///
/// `c`: valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_STORE_CTX_get1_chain(c: *mut StoreCtx) -> *mut Stack {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `c`, `c.chain`: null (gives `None`) or a live object
        // handed out by this library (C contract), aligned by its `Box`; (b)
        // valid for the whole object; (c) shared borrow, no write to it during
        // the call.
        let Some(s) = (unsafe { c.as_ref() }).and_then(|c| unsafe { stack(c.chain) }) else {
            return core::ptr::null_mut();
        };
        let out = new_stack();
        // SAFETY: fresh stack.
        if let Some(o) = unsafe { out.as_mut() } {
            for &p in s.items() {
                // SAFETY: valid certificate held by the chain.
                if let Some(x) = unsafe { x509(p.cast()) } {
                    x.up_ref();
                }
                o.push_ptr(p);
            }
        }
        out
    })
}

/// `X509_verify_cert_error_string`.
#[unsafe(no_mangle)]
pub extern "C" fn X509_verify_cert_error_string(n: c_long) -> *const c_char {
    crate::ffi::guard(core::ptr::null(), || {
        /// Texts, in code order.
        static TEXTS: OnceLock<Vec<CString>> = OnceLock::new();
        ffi::guard(core::ptr::null(), || {
            let t = TEXTS.get_or_init(|| {
                (0..=200)
                    .map(|i| CString::new(VerifyError(i).as_str()).unwrap_or_default())
                    .collect()
            });
            usize::try_from(n)
                .ok()
                .and_then(|i| t.get(i))
                .map_or(c"unknown certificate verification error".as_ptr(), |s| {
                    s.as_ptr()
                })
        })
    })
}

/// `X509_V_ERR_RPK_UNTRUSTED`.
pub(crate) const ERR_RPK_UNTRUSTED: c_int = 95;

/// Verification of a raw public key (OpenSSL's `verify_rpk` without DANE):
/// nothing can vouch for it, so the callback is called once with
/// `X509_V_ERR_RPK_UNTRUSTED` at depth 0 and no current certificate; its
/// answer is the result (0 without a callback).
///
/// # Safety
///
/// `c`: valid context, with no other live reference.
unsafe fn verify_rpk(c: *mut StoreCtx, cb: VerifyCb) -> c_int {
    // SAFETY: (a)–(c) this function's contract.
    unsafe { set_state(c, ERR_RPK_UNTRUSTED, 0, core::ptr::null_mut()) };
    match cb {
        // SAFETY: application callback, valid context (contract).
        Some(f) => c_int::from(unsafe { f(0, c) } != 0),
        None => 0,
    }
}

/// Raw public key verification with DANE (OpenSSL's `dane_verify_rpk`):
/// `X509_V_OK` if a DANE-EE(3) SPKI(1) record matches the key, otherwise
/// `X509_V_ERR_DANE_NO_MATCH` (65), at depth 0; the callback is called once
/// with `ok` = match, and decides (the match alone without a callback).
///
/// # Safety
///
/// `c`: valid context, with no other live reference; `rpk`: valid key.
unsafe fn dane_verify_rpk(
    c: *mut StoreCtx,
    cb: VerifyCb,
    rpk: *mut crate::pkey::EvpPkey,
    dane: &pki_x509::dane::Dane,
) -> c_int {
    // SAFETY: (a)–(c) valid key (contract), shared borrow for the call.
    let spki = unsafe { rpk.as_ref() }
        .and_then(crate::pkey::EvpPkey::store_public)
        .and_then(|k| k.to_der().ok());
    let Some(spki) = spki else {
        // SAFETY: (a)–(c) this function's contract.
        unsafe { set_state(c, VerifyError::UNSPECIFIED.0, 0, core::ptr::null_mut()) };
        return -1;
    };
    let m = dane.match_raw_public_key(&spki).and_then(|index| {
        Some(pki_x509::dane::DaneMatch {
            depth: 0,
            index,
            record: dane.record(index)?.clone(),
            certificate: None,
        })
    });
    let ok = m.is_some();
    let err = if ok { 0 } else { VerifyError::DANE_NO_MATCH.0 };
    // SAFETY: (a)–(c) this function's contract.
    unsafe { set_state(c, err, 0, core::ptr::null_mut()) };
    // SAFETY: (a)–(c) as above.
    if let Some(cx) = unsafe { c.as_mut() } {
        cx.dane_match = m;
    }
    let r = match cb {
        // SAFETY: application callback, valid context (contract).
        Some(f) => c_int::from(unsafe { f(c_int::from(ok), c) } != 0),
        None => c_int::from(ok),
    };
    // OpenSSL's safety net: a failure never leaves `X509_V_OK`.
    if r <= 0
        // SAFETY: (a)–(c) as above.
        && let Some(cx) = unsafe { c.as_mut() }
        && cx.error == 0
    {
        cx.error = VerifyError::UNSPECIFIED.0;
    }
    r
}

/// `X509_STORE_CTX_init_rpk`: prepares the verification of the raw public
/// key `rpk` (borrowed) with the store `st`.
///
/// # Safety
///
/// `c`: valid context; `st`: null or valid store; `rpk`: null or valid key
/// alive until the verification.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_STORE_CTX_init_rpk(
    c: *mut StoreCtx,
    st: *mut Store,
    rpk: *mut crate::pkey::EvpPkey,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) this function's contract, forwarded unchanged.
        if unsafe { X509_STORE_CTX_init(c, st, core::ptr::null_mut(), core::ptr::null_mut()) } != 1
        {
            return 0;
        }
        // SAFETY: (a) `c`: live context (initialised above), aligned by its
        // `Box`; (b) valid for the whole object; (c) exclusive borrow for the
        // call.
        if let Some(cx) = unsafe { ctx(c) } {
            cx.rpk = rpk;
        }
        1
    })
}

/// `X509_STORE_CTX_set0_rpk`: raw public key to verify (borrowed).
///
/// # Safety
///
/// `c`: null or valid context; `rpk`: null or valid key alive until the
/// verification.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_STORE_CTX_set0_rpk(c: *mut StoreCtx, rpk: *mut crate::pkey::EvpPkey) {
    ffi::guard((), || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call.
        if let Some(cx) = unsafe { ctx(c) } {
            cx.rpk = rpk;
        }
    });
}

/// `X509_STORE_CTX_get0_rpk`: raw public key being verified, null if none.
///
/// # Safety
///
/// `c`: null or valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_STORE_CTX_get0_rpk(c: *const StoreCtx) -> *mut crate::pkey::EvpPkey {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { c.as_ref() }.map_or(core::ptr::null_mut(), |cx| cx.rpk)
    })
}

/// Current error, depth and certificate (visible to the callback).
///
/// # Safety
///
/// `c`: valid context, with no other live reference.
unsafe fn set_state(c: *mut StoreCtx, error: c_int, depth: c_int, current: *mut X509) {
    // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) exclusive borrow for the call (the C API forbids concurrent
    // use of one object).
    if let Some(cx) = unsafe { c.as_mut() } {
        cx.error = error;
        cx.error_depth = depth;
        cx.current = current;
    }
}

/// OpenTLS certificate for a `pki-x509` certificate: a known object
/// (same DER) from the pool, otherwise a new object held by the context.
fn object_for(pool: &[*mut X509], extra: &mut Vec<*mut X509>, x: &pki_x509::X509) -> *mut X509 {
    let found = pool.iter().chain(extra.iter()).copied().find(|&p| {
        // SAFETY: valid certificates of the pool (references held).
        unsafe { x509(p) }.is_some_and(|c| c.encode().as_deref() == Some(x.der()))
    });
    found.unwrap_or_else(|| {
        let p = from_pki(x);
        if !p.is_null() {
            extra.push(p);
        }
        p
    })
}

/// `X509_verify_cert`: 1 if the chain is verified (or if the callback
/// accepted each anomaly), 0 otherwise, -1 without a certificate.
///
/// # Safety
///
/// `c`: context initialised by `X509_STORE_CTX_init`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_verify_cert(c: *mut StoreCtx) -> c_int {
    ffi::guard(-1, || {
        let cptr = c;
        // SAFETY: (a)–(c) null or a live context (C contract), exclusive
        // borrow released before the callback.
        let rpk_cb = unsafe { ctx(cptr) }.and_then(|cx| {
            cx.dane_match = None;
            (!cx.rpk.is_null()).then(|| (cx.verify_cb, cx.rpk, cx.dane.clone()))
        });
        if let Some((cb, rpk, dane)) = rpk_cb {
            if let Some(d) = dane {
                // SAFETY: (a)–(c) live context and key (above), no other
                // reference.
                return unsafe { dane_verify_rpk(cptr, cb, rpk, &d) };
            }
            // SAFETY: (a)–(c) live context (above), no other reference.
            return unsafe { verify_rpk(cptr, cb) };
        }
        // Local copies: no reference is kept in the context
        // during the callbacks, which read and write it.
        let (leaf_ptr, store_ptr, untrusted_ptr, params, cb) = {
            // SAFETY: (a) `cptr`: null (gives `None`) or a live object handed
            // out by this library (C contract), aligned by its `Box`; (b) valid
            // for the whole object; (c) exclusive borrow for the call (the C
            // API forbids concurrent use of one object).
            let Some(cx) = (unsafe { ctx(cptr) }) else {
                return -1;
            };
            cx.clear_chain();
            let mut param = cx.param.clone();
            param.params.dane.clone_from(&cx.dane);
            (cx.cert, cx.store, cx.untrusted, param, cx.verify_cb)
        };
        // SAFETY: certificate held by the context.
        let Some(leaf_pki) = (unsafe { x509(leaf_ptr) }).and_then(X509::pki) else {
            raise!(
                LIB_X509,
                X509_R_NO_CERT_SET_FOR_US_TO_VERIFY,
                c"X509_verify_cert"
            );
            return -1;
        };
        // Pool: leaf, untrusted, certificates added to the store.
        let mut pool = vec![leaf_ptr];
        // SAFETY: live stack (`X509_STORE_CTX_init` contract).
        if let Some(s) = unsafe { stack(untrusted_ptr) } {
            pool.extend(s.items().iter().map(|p| p.cast::<X509>()));
        }
        // SAFETY: store held by the context.
        let trust = unsafe { store(store_ptr) }
            .and_then(|s| {
                s.inner.read().ok().map(|g| {
                    pool.extend(g.certs.iter().copied());
                    g.trust.clone()
                })
            })
            .unwrap_or_default();
        let untrusted: Vec<pki_x509::X509> = pool
            .iter()
            .skip(1)
            // SAFETY: valid certificates from the caller.
            .filter_map(|&p| unsafe { x509(p) }.and_then(X509::pki))
            .collect();
        let mut extra = Vec::new();
        // Expected identity (RFC 9525): checked like OpenSSL's `check_id`,
        // after building the chain and before verifying the
        // signatures (first `ok` event).
        // Certificate DNS name matching the expected host: the peer name
        // recorded by OpenSSL's `check_hosts` (`X509_VERIFY_PARAM_get0_peername`).
        // A DANE-EE(3) match with `DANE_FLAG_NO_DANE_EE_NAMECHECKS` skips
        // `check_id` altogether (OpenSSL's `dane_verify`).
        let skip_id = params
            .params
            .dane
            .as_ref()
            .is_some_and(|d| !d.ee_name_checks() && d.matches_end_entity(&leaf_pki));
        let matched = params.host.as_ref().filter(|_| !skip_id).and_then(|h| {
            let c = leaf_pki.cert().ok()?;
            core::iter::once(h)
                .chain(&params.more_hosts)
                .find_map(|h| hostname::check_dns(&c, h, params.hostflags))
        });
        let id_mismatch = leaf_pki.cert().ok().filter(|_| !skip_id).and_then(|c| {
            if params.host.is_some() && matched.is_none() {
                Some(ERR_HOSTNAME_MISMATCH)
            } else if params
                .email
                .as_ref()
                .is_some_and(|m| !hostname::check_email(&c, m))
            {
                Some(ERR_EMAIL_MISMATCH)
            } else if params
                .ip
                .as_ref()
                .is_some_and(|i| !hostname::check_ip(&c, i))
            {
                Some(ERR_IP_ADDRESS_MISMATCH)
            } else {
                None
            }
        });
        let mut id_checked = false;
        let mut id_error = None;
        let mut id_aborted = false;
        // Previous successful event (depth, certificate): `internal_verify`
        // walks from the top, so the issuer at depth d is the certificate
        // seen at depth d + 1 (itself at the top).
        let mut prev: Option<(usize, *mut X509)> = None;
        let outcome = pki_x509::verify::verify_with_callback(
            &leaf_pki,
            &untrusted,
            &trust,
            &params.params,
            &mut |e| {
                if e.ok && !id_checked {
                    id_checked = true;
                    if let Some(code) = id_mismatch {
                        id_error = Some(code);
                        // SAFETY: valid context, with no other live reference.
                        unsafe { set_state(cptr, code, 0, leaf_ptr) };
                        let go = match cb {
                            // SAFETY: caller's callback, valid context.
                            Some(f) => (unsafe { f(0, cptr) }) != 0,
                            None => false,
                        };
                        if !go {
                            id_aborted = true;
                            return false;
                        }
                    }
                }
                let cur = e
                    .cert
                    .map_or(core::ptr::null_mut(), |x| object_for(&pool, &mut extra, x));
                let depth = c_int::try_from(e.depth).unwrap_or(c_int::MAX);
                // SAFETY: valid context, with no other live reference.
                unsafe { set_state(cptr, e.error.0, depth, cur) };
                let issuer = match prev {
                    Some((d, p)) if d == e.depth.saturating_add(1) => p,
                    _ if e.ok => cur,
                    _ => core::ptr::null_mut(),
                };
                if e.ok && !e.crl_path {
                    prev = Some((e.depth, cur));
                }
                // SAFETY: (a)–(c) `cptr`: the live context of this call,
                // no other reference alive here.
                if let Some(cx) = unsafe { cptr.as_mut() } {
                    cx.current_issuer = issuer;
                }
                match cb {
                    // SAFETY: caller's callback, valid context.
                    Some(f) => (unsafe { f(c_int::from(e.ok), cptr) }) != 0,
                    None => e.ok,
                }
            },
        );
        let ok = outcome.completed;
        let chain = new_stack();
        for x in &outcome.chain {
            let p = object_for(&pool, &mut extra, x);
            // SAFETY: valid certificate; the chain holds a reference.
            if let Some(cx) = unsafe { x509(p) } {
                cx.up_ref();
                // SAFETY: fresh, exclusive stack.
                if let Some(s) = unsafe { chain.as_mut() } {
                    s.push_ptr(p.cast());
                }
            }
        }
        // SAFETY: valid context, no callback in progress any more.
        let Some(cx) = (unsafe { ctx(cptr) }) else {
            return -1;
        };
        cx.chain = chain;
        cx.extra = extra;
        cx.dane_match = outcome.dane.clone();
        cx.current_issuer = core::ptr::null_mut();
        cx.error = outcome.error.0;
        cx.error_depth = c_int::try_from(outcome.error_depth).unwrap_or(0);
        // Like OpenSSL's `check_hosts`: reset when a host is expected, set
        // only if the identity check ran (chain built) and a name matched.
        if params.host.is_some() {
            cx.param.peername = if id_checked {
                matched.map(String::into_bytes)
            } else {
                None
            };
        }
        // Identity error: sticky if nothing has replaced it, or if the
        // verification stopped on it.
        if let Some(code) = id_error
            && (outcome.error.is_ok() || id_aborted)
        {
            cx.error = code;
            cx.error_depth = 0;
            cx.current = leaf_ptr;
        }
        c_int::from(ok)
    })
}

/// Message of a verification error (batch 7b, tests).
#[cfg(test)]
fn error_text(n: c_long) -> String {
    // SAFETY: static string returned by the function.
    unsafe { core::ffi::CStr::from_ptr(X509_verify_cert_error_string(n)) }
        .to_string_lossy()
        .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_strings() {
        assert_eq!(error_text(0), "ok");
        assert_eq!(error_text(10), "certificate has expired");
        assert!(error_text(-1).contains("unknown"));
    }
}
