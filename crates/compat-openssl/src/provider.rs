//! Library contexts, providers and initialisation settings
//! (`OSSL_LIB_CTX_*`, `OSSL_PROVIDER_*`, `OPENSSL_INIT_*`).
//!
//! OpenTLS has no dynamic provider (CLAUDE.md §0.4): the algorithms are
//! those of the base, always present. Only the `default` and `base`
//! providers exist; loading any other (`legacy`, `fips`, a third-party
//! module) fails with the errors OpenSSL gives for a provider module that
//! is absent from the system. The `default` provider is available as
//! OpenSSL's fallback is: until a provider is loaded without retaining
//! fallbacks.
//!
//! Configuration files are removed (decisions.md §1.12: `conf`):
//! `OSSL_LIB_CTX_load_config` behaves as with an empty file (it still
//! fails, as OpenSSL does, if the file cannot be opened);
//! `OPENSSL_INIT_set_config_appname` is recorded and unused.
//!
//! `EVP_set_default_properties` accepts the queries the `default` provider
//! satisfies (they change nothing) and refuses the others, `fips=yes`
//! first: OpenSSL accepts any query then fails at each fetch.

use core::ffi::{c_char, c_int, c_void};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::ffi::CString;
use std::sync::Mutex;

use crate::err::{lib, raise, reason};
use crate::ffi;

/// `ERR_LIB_DSO`.
const LIB_DSO: c_int = 37;
/// `DSO_R_CTRL_FAILED`… `DSO_R_LOAD_FAILED`: "could not load the shared
/// library".
const DSO_R_LOAD_FAILED: c_int = 103;
/// `ERR_R_INIT_FAIL` as raised by `provider_init` (common reason 37).
const R_PROVIDER_INIT: c_int = 37 | (0x2 << 18);
/// `ERR_LIB_CONF`.
const LIB_CONF: c_int = 14;
/// `CONF_R_NO_SUCH_FILE`.
const CONF_R_NO_SUCH_FILE: c_int = 114;
/// `BIO_R_NO_SUCH_FILE`.
const BIO_R_NO_SUCH_FILE: c_int = 128;
/// Directory OpenSSL searches for provider modules (reported in errors).
const MODULES_DIR: &str = "/usr/lib64/ossl-modules";

/// `OSSL_LIB_CTX`: state of the providers of a context.
#[derive(Default)]
pub struct LibCtx {
    /// Explicit loads of `default`.
    default_loads: AtomicU32,
    /// Explicit loads of `base`.
    base_loads: AtomicU32,
    /// A provider was loaded without retaining fallbacks: `default` is no
    /// longer implicitly available.
    no_fallback: AtomicBool,
    /// `OSSL_PROVIDER_set_default_search_path` (reported in errors only: no
    /// module is ever loaded).
    search_path: Mutex<Option<String>>,
}

/// Default context (`NULL`).
static DEFAULT_CTX: LibCtx = LibCtx {
    default_loads: AtomicU32::new(0),
    base_loads: AtomicU32::new(0),
    no_fallback: AtomicBool::new(false),
    search_path: Mutex::new(None),
};

/// Context designated by `p` (null: the default context).
///
/// # Safety
///
/// `p`: null or a context from `OSSL_LIB_CTX_new`, alive.
unsafe fn ctx<'a>(p: *const LibCtx) -> &'a LibCtx {
    // SAFETY: (a)–(c) contract; only atomics are modified through it.
    unsafe { p.as_ref() }.unwrap_or(&DEFAULT_CTX)
}

/// Provider of OpenTLS.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Which {
    /// `default`.
    Default,
    /// `base`.
    Base,
}

/// `OSSL_PROVIDER`: one load of a provider in a context.
pub struct Provider {
    /// Context (null: default).
    ctx: *const LibCtx,
    /// Provider.
    which: Which,
}

/// Load counter of `w` in `c`.
fn counter(c: &LibCtx, w: Which) -> &AtomicU32 {
    match w {
        Which::Default => &c.default_loads,
        Which::Base => &c.base_loads,
    }
}

/// `OSSL_LIB_CTX_new`.
#[unsafe(no_mangle)]
pub extern "C" fn OSSL_LIB_CTX_new() -> *mut LibCtx {
    ffi::guard(core::ptr::null_mut(), || ffi::into_raw(LibCtx::default()))
}

/// `OSSL_LIB_CTX_free` (null: nothing).
///
/// # Safety
///
/// `c`: null or from `OSSL_LIB_CTX_new`, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_LIB_CTX_free(c: *mut LibCtx) {
    // SAFETY: ownership handed over (contract).
    ffi::guard((), || unsafe { ffi::free(c) });
}

/// `OSSL_LIB_CTX_load_config`: 1 if the file can be read (its content is
/// ignored: no configuration module in OpenTLS), 0 otherwise.
///
/// # Safety
///
/// `c`: null or a live context; `file`: null or a C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_LIB_CTX_load_config(_c: *mut LibCtx, file: *const c_char) -> c_int {
    ffi::guard(0, || {
        // SAFETY: bounded C string or null (contract).
        let Some(f) = (unsafe { ffi::cstr(file) }) else {
            // Default configuration file: treated as empty.
            return 1;
        };
        let path = String::from_utf8_lossy(f).into_owned();
        match std::fs::File::open(&path) {
            Ok(_) => 1,
            Err(e) => {
                let errno = e.raw_os_error().unwrap_or(0);
                raise!(
                    lib::SYS,
                    errno,
                    c"BIO_new_file",
                    &format!("calling fopen({path}, rb)")
                );
                if errno == 2 {
                    raise!(lib::BIO, BIO_R_NO_SUCH_FILE, c"BIO_new_file");
                    raise!(LIB_CONF, CONF_R_NO_SUCH_FILE, c"def_load");
                } else {
                    raise!(lib::BIO, 2 | (0x2 << 18), c"BIO_new_file");
                }
                0
            }
        }
    })
}

/// Loads `name` in `c` (`retain`: fallbacks kept).
fn load(c: *const LibCtx, name: &[u8], retain: bool) -> *mut Provider {
    let which = match name {
        b"default" => Which::Default,
        b"base" => Which::Base,
        _ => {
            let n = String::from_utf8_lossy(name);
            // SAFETY: null or live context (callers' contract).
            let path = unsafe { ctx(c) }
                .search_path
                .lock()
                .ok()
                .and_then(|p| p.clone());
            let so = format!("{}/{n}.so", path.as_deref().unwrap_or(MODULES_DIR));
            raise!(
                LIB_DSO,
                DSO_R_LOAD_FAILED,
                c"dlfcn_load",
                &format!(
                    "filename({so}): {so}: cannot open shared object file: No such file or directory"
                )
            );
            raise!(LIB_DSO, DSO_R_LOAD_FAILED, c"DSO_load");
            raise!(
                lib::CRYPTO,
                R_PROVIDER_INIT,
                c"provider_init",
                &format!("name={n}")
            );
            return core::ptr::null_mut();
        }
    };
    // SAFETY: null or live context (callers' contract).
    let x = unsafe { ctx(c) };
    counter(x, which).fetch_add(1, Ordering::AcqRel);
    if !retain {
        x.no_fallback.store(true, Ordering::Release);
    }
    ffi::into_raw(Provider { ctx: c, which })
}

/// `OSSL_PROVIDER_load`.
///
/// # Safety
///
/// `c`: null or a live context; `name`: null or a C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_PROVIDER_load(c: *mut LibCtx, name: *const c_char) -> *mut Provider {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: bounded C string or null (contract).
        unsafe { ffi::cstr(name) }.map_or(core::ptr::null_mut(), |n| load(c, n, false))
    })
}

/// `OSSL_PROVIDER_try_load`.
///
/// # Safety
///
/// See [`OSSL_PROVIDER_load`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_PROVIDER_try_load(
    c: *mut LibCtx,
    name: *const c_char,
    retain_fallbacks: c_int,
) -> *mut Provider {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: bounded C string or null (contract).
        unsafe { ffi::cstr(name) }
            .map_or(core::ptr::null_mut(), |n| load(c, n, retain_fallbacks != 0))
    })
}

/// `OSSL_PROVIDER_unload`: 1 (0 for null).
///
/// # Safety
///
/// `p`: null or from `OSSL_PROVIDER_load` / `try_load`, not used
/// afterwards; its context still alive.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_PROVIDER_unload(p: *mut Provider) -> c_int {
    ffi::guard(0, || {
        // SAFETY: ownership handed over (contract).
        let Some(prov) = (unsafe { ffi::take(p) }) else {
            return 0;
        };
        // SAFETY: context alive (contract).
        let c = counter(unsafe { ctx(prov.ctx) }, prov.which);
        let _ = c.fetch_update(Ordering::AcqRel, Ordering::Acquire, |v| v.checked_sub(1));
        1
    })
}

/// `OSSL_PROVIDER_available`.
///
/// # Safety
///
/// `c`: null or a live context; `name`: null or a C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_PROVIDER_available(c: *mut LibCtx, name: *const c_char) -> c_int {
    ffi::guard(0, || {
        // SAFETY: null or live context (contract).
        let x = unsafe { ctx(c) };
        // SAFETY: bounded C string or null (contract).
        let avail = match unsafe { ffi::cstr(name) } {
            Some(b"default") => {
                x.default_loads.load(Ordering::Acquire) > 0
                    || !x.no_fallback.load(Ordering::Acquire)
            }
            Some(b"base") => x.base_loads.load(Ordering::Acquire) > 0,
            _ => false,
        };
        c_int::from(avail)
    })
}

/// `OSSL_PROVIDER_get0_name` (static string, null for null).
///
/// # Safety
///
/// `p`: null or a live provider.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_PROVIDER_get0_name(p: *const Provider) -> *const c_char {
    ffi::guard(core::ptr::null(), || {
        // SAFETY: (a)–(c) null or a live provider (contract), read only.
        match unsafe { p.as_ref() }.map(|p| p.which) {
            Some(Which::Default) => c"default".as_ptr(),
            Some(Which::Base) => c"base".as_ptr(),
            None => core::ptr::null(),
        }
    })
}

/// Callback of `OSSL_PROVIDER_do_all`.
type DoAllCb = Option<unsafe extern "C" fn(*mut Provider, *mut c_void) -> c_int>;

/// `OSSL_PROVIDER_do_all`: calls `cb` for each active provider (`default`,
/// also as a fallback, then `base`) until it returns 0; 1, or 0 when `cb`
/// stopped. The provider given is valid during the call only.
///
/// # Safety
///
/// `c`: null or a live context; `cb`: a function accepting a provider and
/// `cbdata`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_PROVIDER_do_all(
    c: *mut LibCtx,
    cb: DoAllCb,
    cbdata: *mut c_void,
) -> c_int {
    ffi::guard(0, || {
        let Some(cb) = cb else {
            return 0;
        };
        // SAFETY: null or live context (contract).
        let x = unsafe { ctx(c) };
        let default =
            x.default_loads.load(Ordering::Acquire) > 0 || !x.no_fallback.load(Ordering::Acquire);
        let base = x.base_loads.load(Ordering::Acquire) > 0;
        for (active, which) in [(default, Which::Default), (base, Which::Base)] {
            if !active {
                continue;
            }
            let mut p = Provider { ctx: c, which };
            // SAFETY: application callback with a provider valid during the
            // call and its argument (contract).
            if unsafe { cb(&raw mut p, cbdata) } == 0 {
                return 0;
            }
        }
        1
    })
}

/// `OSSL_PROVIDER_set_default_search_path`: 1. The path only appears in the
/// error of a refused module: OpenTLS loads none.
///
/// # Safety
///
/// `c`: null or a live context; `path`: null or a C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_PROVIDER_set_default_search_path(
    c: *mut LibCtx,
    path: *const c_char,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: bounded C string or null (contract).
        let new = unsafe { ffi::cstr(path) }.map(|p| String::from_utf8_lossy(p).into_owned());
        if new.is_none() && !path.is_null() {
            return 0;
        }
        // SAFETY: null or live context (contract).
        match unsafe { ctx(c) }.search_path.lock() {
            Ok(mut p) => {
                *p = new;
                1
            }
            Err(_) => 0,
        }
    })
}

/// `EVP_R_DEFAULT_QUERY_PARSE_ERROR`.
const R_DEFAULT_QUERY_PARSE_ERROR: c_int = 210;

/// Is the clause `c` of a property query satisfied by the algorithms of the
/// `default` provider (whose only property is `provider=default`)? `None`:
/// malformed clause.
fn clause_ok(c: &str) -> Option<bool> {
    let c = c.trim();
    let (c, optional) = c
        .strip_prefix('?')
        .map_or((c, false), |r| (r.trim_start(), true));
    let (c, removal) = c
        .strip_prefix('-')
        .map_or((c, false), |r| (r.trim_start(), true));
    let (name, value, differs) = match c.split_once('=') {
        // A name alone means `name=yes`.
        None => (c, "yes", false),
        Some((n, v)) => match n.strip_suffix('!') {
            Some(n) => (n, v, true),
            None => (n, v, false),
        },
    };
    let (name, value) = (name.trim(), value.trim());
    let word = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    };
    if !word(name) || !name.starts_with(|c: char| c.is_ascii_alphabetic()) || !word(value) {
        return None;
    }
    if optional || removal {
        return Some(true);
    }
    let same = if name.eq_ignore_ascii_case("provider") {
        value.eq_ignore_ascii_case("default")
    } else {
        // Undefined property: equal to `no`.
        value.eq_ignore_ascii_case("no")
    };
    Some(same != differs)
}

/// `EVP_set_default_properties`: 1 for a query the `default` provider
/// satisfies (null, empty, `provider=default`, `fips=no`, optional clauses);
/// 0 with an explicit error otherwise (`fips=yes`: no FIPS provider).
///
/// # Safety
///
/// `propq`: null or a C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_set_default_properties(
    _c: *mut LibCtx,
    propq: *const c_char,
) -> c_int {
    ffi::guard(0, || {
        const FUNC: &core::ffi::CStr = c"EVP_set_default_properties";
        if propq.is_null() {
            return 1;
        }
        // SAFETY: bounded C string (contract).
        let Some(q) = (unsafe { ffi::cstr_utf8(propq) }) else {
            raise!(lib::EVP, R_DEFAULT_QUERY_PARSE_ERROR, FUNC);
            return 0;
        };
        if q.trim().is_empty() {
            return 1;
        }
        for clause in q.split(',') {
            match clause_ok(clause) {
                Some(true) => {}
                Some(false) => {
                    raise!(
                        lib::EVP,
                        reason::UNSUPPORTED,
                        FUNC,
                        &format!(
                            "property query \"{}\" matches no algorithm of OpenTLS \
                             (provider=default only, no FIPS provider)",
                            clause.trim()
                        )
                    );
                    return 0;
                }
                None => {
                    raise!(lib::EVP, R_DEFAULT_QUERY_PARSE_ERROR, FUNC);
                    return 0;
                }
            }
        }
        1
    })
}

/// `OPENSSL_INIT_SETTINGS`.
#[derive(Default)]
pub struct InitSettings {
    /// `OPENSSL_INIT_set_config_appname` (unused: no configuration).
    appname: Option<CString>,
}

/// `OPENSSL_INIT_new`.
#[unsafe(no_mangle)]
pub extern "C" fn OPENSSL_INIT_new() -> *mut InitSettings {
    ffi::guard(core::ptr::null_mut(), || {
        ffi::into_raw(InitSettings::default())
    })
}

/// `OPENSSL_INIT_set_config_appname`: 1.
///
/// # Safety
///
/// `s`: null or a live settings object; `name`: null or a C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OPENSSL_INIT_set_config_appname(
    s: *mut InitSettings,
    name: *const c_char,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) null or live settings, exclusive (contract).
        let Some(x) = (unsafe { ffi::handle_mut(s) }) else {
            return 0;
        };
        // SAFETY: bounded C string or null (contract).
        x.appname = unsafe { ffi::cstr(name) }.and_then(|n| CString::new(n).ok());
        1
    })
}

/// `OPENSSL_INIT_free`.
///
/// # Safety
///
/// `s`: null or from `OPENSSL_INIT_new`, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OPENSSL_INIT_free(s: *mut InitSettings) {
    // SAFETY: ownership handed over (contract).
    ffi::guard((), || unsafe { ffi::free(s) });
}

/// Name recorded in settings (tests).
#[cfg(test)]
fn appname(s: &InitSettings) -> Option<&std::ffi::CStr> {
    s.appname.as_deref()
}

#[cfg(test)]
#[allow(
    clippy::multiple_unsafe_ops_per_block,
    clippy::undocumented_unsafe_blocks
)]
mod tests {
    use super::*;

    #[test]
    fn fallback_and_unload() {
        let c = OSSL_LIB_CTX_new();
        unsafe {
            assert_eq!(OSSL_PROVIDER_available(c, c"default".as_ptr()), 1);
            let b = OSSL_PROVIDER_load(c, c"base".as_ptr());
            assert!(!b.is_null());
            assert_eq!(OSSL_PROVIDER_available(c, c"default".as_ptr()), 0);
            assert_eq!(OSSL_PROVIDER_available(c, c"base".as_ptr()), 1);
            assert_eq!(OSSL_PROVIDER_unload(b), 1);
            assert_eq!(OSSL_PROVIDER_available(c, c"base".as_ptr()), 0);
            assert!(OSSL_PROVIDER_load(c, c"legacy".as_ptr()).is_null());
            OSSL_LIB_CTX_free(c);
        }
        crate::err::clear();
    }

    #[test]
    fn default_properties() {
        for ok in [
            "",
            " ",
            "provider=default",
            "fips=no",
            "?fips=yes",
            "-fips",
            "fips!=yes , provider = default",
        ] {
            let q = CString::new(ok).unwrap_or_default();
            let r = unsafe { EVP_set_default_properties(core::ptr::null_mut(), q.as_ptr()) };
            assert_eq!(r, 1, "{ok}");
        }
        for bad in [
            "fips=yes",
            "fips",
            "provider=legacy",
            "provider!=default",
            "fips=no,,",
            "=x",
            "a b=c",
        ] {
            let q = CString::new(bad).unwrap_or_default();
            let r = unsafe { EVP_set_default_properties(core::ptr::null_mut(), q.as_ptr()) };
            assert_eq!(r, 0, "{bad}");
            assert!(crate::err::peek_code().is_some());
            crate::err::clear();
        }
    }

    #[test]
    fn settings() {
        let s = OPENSSL_INIT_new();
        unsafe {
            assert_eq!(OPENSSL_INIT_set_config_appname(s, c"nginx".as_ptr()), 1);
            assert_eq!(appname(&*s), Some(c"nginx"));
            OPENSSL_INIT_free(s);
        }
    }
}
