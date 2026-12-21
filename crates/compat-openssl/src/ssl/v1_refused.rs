//! `libssl` functions of the v1 target programs that the OpenTLS policy
//! refuses (decisions.md §1.28): exported so the programs load, each with a
//! deterministic failure and an explicit error text.
//!
//! - SRP (`SSL_CTX_set_srp_*`, `SSL_get_srp_*`, `SSL_set_srp_server_param`):
//!   password-authenticated key exchange outside the active core;
//! - renegotiation (`SSL_renegotiate`): prohibited (CLAUDE.md §0.2, hardened
//!   TLS 1.2 without renegotiation, decisions.md §1.18);
//! - compression (`SSL_get_current_compression`,
//!   `SSL_COMP_get_compression_methods`, `SSL_CTX_compress_certs`): none;
//! - finite-field DH (`SSL_CTX_set0_tmp_dh_pkey`): removed (§1.12);
//! - kernel TLS (`SSL_sendfile`): not provided.
//!
//! Validation: `tests/diff/policy_libssl_v1w1_refused.c`.

use super::conn::Ssl;
use super::ctx::SslCtx;
use super::{raise_ssl, reason};
use crate::ffi;
use crate::pkey::EvpPkey;
use crate::stack::Stack;
use core::ffi::{CStr, c_char, c_int, c_void};
use std::sync::OnceLock;

/// `SSL_R_NO_RENEGOTIATION`.
const NO_RENEGOTIATION: c_int = 339;
/// `SSL_R_UNSUPPORTED_COMPRESSION_ALGORITHM`.
const UNSUPPORTED_COMPRESSION_ALGORITHM: c_int = 257;
/// `SSL_R_UNINITIALIZED`.
const UNINITIALIZED: c_int = 276;

/// Records the refusal of `what` by `func`.
#[track_caller]
fn refuse(r: c_int, func: &CStr, what: &str) {
    raise_ssl(r, func, Some(what));
}

/// SRP refusal text.
const SRP: &str = "SRP is not provided by OpenTLS (outside the supported algorithm set): \
                   use TLS 1.3 with certificates or external PSKs";

/// Defines an exported SRP setter of `SSL_CTX` refused with 0.
macro_rules! srp_ctx {
    ($(#[$doc:meta])* $name:ident, $ty:ty) => {
        $(#[$doc])*
        #[unsafe(export_name = concat!("opentls_libssl_", stringify!($name)))]
        pub extern "C" fn $name(_c: *mut SslCtx, _v: $ty) -> c_int {
            ffi::guard(0, || {
                refuse(UNINITIALIZED, c"SSL_CTX_set_srp", SRP);
                0
            })
        }
    };
}

srp_ctx!(
    /// `SSL_CTX_set_srp_username`: refused (0).
    SSL_CTX_set_srp_username, *mut c_char
);
srp_ctx!(
    /// `SSL_CTX_set_srp_password`: refused (0).
    SSL_CTX_set_srp_password, *mut c_char
);
srp_ctx!(
    /// `SSL_CTX_set_srp_cb_arg`: refused (0).
    SSL_CTX_set_srp_cb_arg, *mut c_void
);
srp_ctx!(
    /// `SSL_CTX_set_srp_username_callback`: refused (0); the callback is
    /// never called.
    SSL_CTX_set_srp_username_callback, Option<unsafe extern "C" fn(*mut Ssl, *mut c_int, *mut c_void) -> c_int>
);

/// `SSL_get_srp_username`: null (no SRP).
#[unsafe(export_name = "opentls_libssl_SSL_get_srp_username")]
pub extern "C" fn SSL_get_srp_username(_s: *mut Ssl) -> *mut c_char {
    ffi::guard(core::ptr::null_mut(), core::ptr::null_mut)
}

/// `SSL_get_srp_userinfo`: null (no SRP).
#[unsafe(export_name = "opentls_libssl_SSL_get_srp_userinfo")]
pub extern "C" fn SSL_get_srp_userinfo(_s: *mut Ssl) -> *mut c_char {
    ffi::guard(core::ptr::null_mut(), core::ptr::null_mut)
}

/// `SSL_set_srp_server_param`: refused (-1, as OpenSSL's failure).
#[unsafe(export_name = "opentls_libssl_SSL_set_srp_server_param")]
pub extern "C" fn SSL_set_srp_server_param(
    _s: *mut Ssl,
    _n: *const c_void,
    _g: *const c_void,
    _sa: *mut c_void,
    _v: *mut c_void,
    _info: *mut c_char,
) -> c_int {
    ffi::guard(-1, || {
        refuse(UNINITIALIZED, c"SSL_set_srp_server_param", SRP);
        -1
    })
}

/// `SSL_renegotiate`: refused (0).
#[unsafe(export_name = "opentls_libssl_SSL_renegotiate")]
pub extern "C" fn SSL_renegotiate(_s: *mut Ssl) -> c_int {
    ffi::guard(0, || {
        refuse(
            NO_RENEGOTIATION,
            c"SSL_renegotiate",
            "renegotiation is prohibited by the OpenTLS security policy: use SSL_key_update (TLS 1.3)",
        );
        0
    })
}

/// `SSL_get_current_compression`: null (never any compression).
#[unsafe(export_name = "opentls_libssl_SSL_get_current_compression")]
pub extern "C" fn SSL_get_current_compression(_s: *const Ssl) -> *const c_void {
    ffi::guard(core::ptr::null(), core::ptr::null)
}

/// Empty compression methods list (lives as long as the library).
static COMP_METHODS: OnceLock<usize> = OnceLock::new();

/// `SSL_COMP_get_compression_methods`: an empty list (no method can be
/// added: `SSL_COMP_add_compression_method` is not provided).
#[unsafe(export_name = "opentls_libssl_SSL_COMP_get_compression_methods")]
pub extern "C" fn SSL_COMP_get_compression_methods() -> *mut Stack {
    ffi::guard(core::ptr::null_mut(), || {
        *COMP_METHODS.get_or_init(|| crate::stack::new_stack() as usize) as *mut Stack
    })
}

/// `SSL_CTX_compress_certs`: refused (0, certificate compression not
/// provided).
#[unsafe(export_name = "opentls_libssl_SSL_CTX_compress_certs")]
pub extern "C" fn SSL_CTX_compress_certs(_c: *mut SslCtx, _alg: c_int) -> c_int {
    ffi::guard(0, || {
        refuse(
            UNSUPPORTED_COMPRESSION_ALGORITHM,
            c"SSL_CTX_compress_certs",
            "certificate compression is not provided by OpenTLS",
        );
        0
    })
}

/// `SSL_CTX_set0_tmp_dh_pkey`: refused (0; the key stays the caller's).
#[unsafe(export_name = "opentls_libssl_SSL_CTX_set0_tmp_dh_pkey")]
pub extern "C" fn SSL_CTX_set0_tmp_dh_pkey(_c: *mut SslCtx, _dh: *mut EvpPkey) -> c_int {
    ffi::guard(0, || {
        refuse(
            reason::NO_CIPHERS_AVAILABLE,
            c"SSL_CTX_set0_tmp_dh_pkey",
            "finite-field DH is prohibited by the OpenTLS security policy: ECDHE groups \
             (X25519, P-256, hybrids) are used",
        );
        0
    })
}

/// `SSL_sendfile`: refused (-1, kernel TLS not provided); the caller falls
/// back to `SSL_write`.
#[unsafe(export_name = "opentls_libssl_SSL_sendfile")]
pub extern "C" fn SSL_sendfile(
    _s: *mut Ssl,
    _fd: c_int,
    _offset: i64,
    _size: usize,
    _flags: c_int,
) -> isize {
    ffi::guard(-1, || {
        refuse(
            reason::UNSUPPORTED_PROTOCOL,
            c"SSL_sendfile",
            "SSL_sendfile is not provided by OpenTLS (no kernel TLS): use SSL_write",
        );
        -1
    })
}
