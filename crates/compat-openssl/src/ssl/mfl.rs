//! `max_fragment_length` (RFC 6066 §4): client request
//! (`SSL_CTX_set_tlsext_max_fragment_length`,
//! `SSL_set_tlsext_max_fragment_length`) and negotiated value of a session
//! (`SSL_SESSION_get_max_fragment_length`). The negotiation and the record
//! limits live in `tls-proto`.

use super::conn::{Ssl, ssl_settings_pub};
use super::ctx::{SslCtx, ctx_settings};
use super::session::{SslSession, session};
use super::{raise_ssl, reason};
use core::ffi::{CStr, c_int};
use core::sync::atomic::Ordering;
use tls_proto::config::MaxFragmentLength;

/// `TLSEXT_max_fragment_length_DISABLED` or a code 1 to 4
/// (`TLSEXT_max_fragment_length_512` … `_4096`), else
/// `SSL_R_TLS_EXT_INVALID_MAX_FRAGMENT_LENGTH`.
fn checked(mode: u8, func: &CStr) -> Option<u8> {
    if mode == 0 || MaxFragmentLength::from_code(mode).is_some() {
        Some(mode)
    } else {
        raise_ssl(reason::TLS_EXT_INVALID_MAX_FRAGMENT_LENGTH, func, None);
        None
    }
}

/// Requested length of a code (`None` for 0, disabled).
pub(crate) fn requested(mode: u8) -> Option<MaxFragmentLength> {
    MaxFragmentLength::from_code(mode)
}

/// Records on `p` the code negotiated by its connection.
pub(crate) fn stamp(p: *const SslSession, negotiated: Option<MaxFragmentLength>) {
    // SAFETY: (a)–(c) null or a session referenced by the caller; only an
    // atomic field is written.
    if let Some(r) = unsafe { session(p) } {
        r.max_fragment_len.store(
            negotiated.map_or(0, MaxFragmentLength::code),
            Ordering::Relaxed,
        );
    }
}

/// `SSL_CTX_set_tlsext_max_fragment_length`: code requested by the
/// client connections of `c` (0: none).
///
/// # Safety
///
/// `c`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_set_tlsext_max_fragment_length")]
pub unsafe extern "C" fn SSL_CTX_set_tlsext_max_fragment_length(c: *mut SslCtx, mode: u8) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(s) = (unsafe { ctx_settings(c) }) else {
            return 0;
        };
        match checked(mode, c"SSL_CTX_set_tlsext_max_fragment_length") {
            Some(m) => {
                s.max_fragment_len = m;
                1
            }
            None => 0,
        }
    })
}

/// `SSL_set_tlsext_max_fragment_length`: code requested by the client
/// connection `s` (0: none).
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_set_tlsext_max_fragment_length")]
pub unsafe extern "C" fn SSL_set_tlsext_max_fragment_length(s: *mut Ssl, mode: u8) -> c_int {
    crate::ffi::guard(0, || {
        let Some(m) = checked(mode, c"SSL_set_tlsext_max_fragment_length") else {
            return 0;
        };
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        match unsafe { ssl_settings_pub(s) } {
            Some(mut st) => {
                st.max_fragment_len = m;
                1
            }
            None => 0,
        }
    })
}

/// `SSL_SESSION_get_max_fragment_length`: code negotiated by the
/// connection that made the session (`TLSEXT_max_fragment_length_DISABLED`
/// when none was negotiated, for a session built by the application and for
/// a session decoded from DER).
///
/// # Safety
///
/// `s`: null or a valid session.
#[unsafe(export_name = "opentls_libssl_SSL_SESSION_get_max_fragment_length")]
pub unsafe extern "C" fn SSL_SESSION_get_max_fragment_length(s: *const SslSession) -> u8 {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, only an atomic field is read.
        unsafe { session(s) }.map_or(0, |r| r.max_fragment_len.load(Ordering::Relaxed))
    })
}
