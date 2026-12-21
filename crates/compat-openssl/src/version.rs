//! Initialisation and version (`OPENSSL_init_crypto`, `OpenSSL_version`,
//! `OpenSSL_version_num`, …).
//!
//! The advertised number is that of the reproduced ABI (OpenSSL 4.0.4,
//! `0x40000040`), which callers compare to enable features; the text of
//! `OpenSSL_version(OPENSSL_VERSION)` names OpenTLS, so that no log
//! confuses the two libraries.

use core::ffi::{c_char, c_int, c_uint, c_ulong, c_void};

/// `OPENSSL_VERSION_NUMBER` of the reproduced ABI (4.0.4).
pub const VERSION_NUMBER: c_ulong = 0x4000_0040;

/// `OPENSSL_init_crypto`: nothing to initialise (the `crypto-core`
/// self-tests run on the first use of each family); 1.
#[unsafe(no_mangle)]
pub extern "C" fn OPENSSL_init_crypto(_opts: u64, _settings: *const c_void) -> c_int {
    crate::ffi::guard(0, || 1)
}

/// `OPENSSL_cleanup`: nothing to free (the state is thread-local and
/// freed when threads exit).
#[unsafe(no_mangle)]
pub extern "C" fn OPENSSL_cleanup() {
    crate::ffi::guard((), || {})
}

/// `OpenSSL_version_num`.
#[unsafe(no_mangle)]
pub extern "C" fn OpenSSL_version_num() -> c_ulong {
    crate::ffi::guard(0, || VERSION_NUMBER)
}

/// `OPENSSL_version_major`.
#[unsafe(no_mangle)]
pub extern "C" fn OPENSSL_version_major() -> c_uint {
    crate::ffi::guard(0, || 4)
}

/// `OPENSSL_version_minor`.
#[unsafe(no_mangle)]
pub extern "C" fn OPENSSL_version_minor() -> c_uint {
    crate::ffi::guard(0, || 0)
}

/// `OPENSSL_version_patch`.
#[unsafe(no_mangle)]
pub extern "C" fn OPENSSL_version_patch() -> c_uint {
    crate::ffi::guard(0, || 4)
}

/// `OPENSSL_version_pre_release`: empty (released version).
#[unsafe(no_mangle)]
pub extern "C" fn OPENSSL_version_pre_release() -> *const c_char {
    crate::ffi::guard(core::ptr::null(), || c"".as_ptr())
}

/// `OPENSSL_version_build_metadata`: empty.
#[unsafe(no_mangle)]
pub extern "C" fn OPENSSL_version_build_metadata() -> *const c_char {
    crate::ffi::guard(core::ptr::null(), || c"".as_ptr())
}

/// `OpenSSL_version(type)`: texts from `OPENSSL_VERSION` (0) to
/// `OPENSSL_WINCTX` (10), "not available" beyond, like OpenSSL.
#[unsafe(no_mangle)]
pub extern "C" fn OpenSSL_version(t: c_int) -> *const c_char {
    crate::ffi::guard(core::ptr::null(), || {
        match t {
            0 => c"OpenTLS 0.1.0 (OpenSSL 4.0.4 compatible)",
            1 => c"compiler: rustc",
            2 => c"built on: reproducible build, date unspecified",
            3 => c"platform: linux-x86_64",
            4 => c"OPENSSLDIR: \"/usr/lib64/opentls\"",
            5 => c"ENGINESDIR: N/A",
            6 | 7 => c"4.0.4",
            8 => c"MODULESDIR: N/A",
            9 => c"CPUINFO: N/A",
            10 => c"OSSL_WINCTX: Undefined",
            _ => c"not available",
        }
        .as_ptr()
    })
}
