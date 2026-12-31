//! Connection state read by HAProxy: handshake state, hello randoms and
//! offered suites, plus the mechanisms OpenTLS does not have and whose
//! functions report so:
//!
//! - asynchronous jobs (`SSL_MODE_ASYNC`, engines): none, the answers are
//!   those of OpenSSL for a connection without asynchronous job;
//! - renegotiation: prohibited (CLAUDE.md §0.2), never pending;
//! - NPN (`next_protocol_negotiation`): obsolete, replaced by ALPN. The
//!   callbacks are refused with an error (the setters return `void`) and
//!   nothing is ever negotiated.
//!
//! `SSL_get_state` has no intermediate state: `TLS_ST_BEFORE`,
//! `TLS_ST_CW_CLNT_HELLO` (client) or `TLS_ST_SR_CLNT_HELLO` (server) during
//! the handshake, `TLS_ST_OK`. As in OpenSSL, a server stays in
//! `TLS_ST_BEFORE` until it receives a `ClientHello` (HAProxy tells an empty
//! connection from a failed handshake with it).

use super::{Conn, Role, Ssl, outer, ssl_ref};
use crate::ffi;
use crate::ssl::ctx::SslCtx;
use crate::ssl::{raise_ssl, reason};
use core::ffi::{CStr, c_int, c_uchar, c_uint, c_void};

/// `TLS_ST_BEFORE`.
const ST_BEFORE: c_int = 0;
/// `TLS_ST_OK`.
const ST_OK: c_int = 1;
/// `TLS_ST_CW_CLNT_HELLO`.
const ST_CW_CLNT_HELLO: c_int = 13;
/// `TLS_ST_SR_CLNT_HELLO`.
const ST_SR_CLNT_HELLO: c_int = 22;

/// `SSL_get_state` (`OSSL_HANDSHAKE_STATE`; see the module documentation).
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_get_state")]
pub unsafe extern "C" fn SSL_get_state(s: *const Ssl) -> c_int {
    ffi::guard(ST_BEFORE, || {
        // SAFETY: (a)–(c) null or a valid connection, shared access.
        let Some(o) = (unsafe { outer(s) }) else {
            return ST_BEFORE;
        };
        let during = if o.sh.role.get() == Role::Server {
            if o.sh.v1.hello_info.borrow().seen {
                ST_SR_CLNT_HELLO
            } else {
                ST_BEFORE
            }
        } else {
            ST_CW_CLNT_HELLO
        };
        // Borrowed: called from a callback of the handshake.
        let Ok(x) = o.inner.try_borrow() else {
            return during;
        };
        if x.conn.is_none() && x.dtls.is_none() {
            ST_BEFORE
        } else if !x.handshaking() {
            ST_OK
        } else {
            during
        }
    })
}

/// Copies a hello random (client or server) as OpenSSL: its size (32) when
/// `outlen` is 0, else the number of bytes copied.
///
/// # Safety
///
/// `s`: null or a valid connection; `out`: writable over `outlen` bytes.
unsafe fn random(s: *const Ssl, out: *mut c_uchar, outlen: usize, server: bool) -> usize {
    // SAFETY: (a)–(c) null or a valid connection, shared access (none during
    // a callback of the handshake: zeros).
    if unsafe { outer(s) }.is_none() {
        return 0;
    }
    if outlen == 0 {
        return 32;
    }
    // SAFETY: same.
    let x = unsafe { ssl_ref(s) };
    let value = x.map_or([0u8; 32], |x| match (&x.conn, x.dtls_conn()) {
        (Some(Conn::Client(c)), _) if server => *c.server_random(),
        (Some(Conn::Client(c)), _) => *c.client_random(),
        (Some(Conn::Server(c)), _) if server => *c.server_random(),
        (Some(Conn::Server(c)), _) => *c.client_random(),
        (None, Some(d)) if server => *d.server_random(),
        (None, Some(d)) => *d.client_random(),
        (None, None) => [0; 32],
    });
    let n = outlen.min(value.len());
    // SAFETY: `out` writable over `outlen` >= `n` bytes (contract), null
    // refused by `ffi::write`.
    if unsafe { ffi::write(out, value.get(..n).unwrap_or_default()) } {
        n
    } else {
        0
    }
}

/// `SSL_get_client_random` (zeros before the `ClientHello`).
///
/// # Safety
///
/// `s`: null or a valid connection; `out`: writable over `outlen` bytes.
#[unsafe(export_name = "opentls_libssl_SSL_get_client_random")]
pub unsafe extern "C" fn SSL_get_client_random(
    s: *const Ssl,
    out: *mut c_uchar,
    outlen: usize,
) -> usize {
    // SAFETY: contract forwarded.
    ffi::guard(0, || unsafe { random(s, out, outlen, false) })
}

/// `SSL_get_server_random` (zeros before the `ServerHello`).
///
/// # Safety
///
/// `s`: null or a valid connection; `out`: writable over `outlen` bytes.
#[unsafe(export_name = "opentls_libssl_SSL_get_server_random")]
pub unsafe extern "C" fn SSL_get_server_random(
    s: *const Ssl,
    out: *mut c_uchar,
    outlen: usize,
) -> usize {
    // SAFETY: contract forwarded.
    ffi::guard(0, || unsafe { random(s, out, outlen, true) })
}

/// `SSL_client_hello_get0_ciphers`: suites offered (two bytes each, wire
/// order) and their length in bytes, only during the `ClientHello` callback.
///
/// # Safety
///
/// `s`: null or a valid connection; `out`: null or writable.
#[unsafe(export_name = "opentls_libssl_SSL_client_hello_get0_ciphers")]
pub unsafe extern "C" fn SSL_client_hello_get0_ciphers(
    s: *mut Ssl,
    out: *mut *const c_uchar,
) -> usize {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) null or a valid connection, shared access.
        let Some(o) = (unsafe { outer(s) }) else {
            return 0;
        };
        // `hello`: only set during the callback.
        if o.sh.v1.hello.borrow().is_none() {
            return 0;
        }
        let info = o.sh.v1.hello_info.borrow();
        // The vector lives until the next `ClientHello`, as OpenSSL's pointer
        // into the message.
        // SAFETY: (a)–(c) `out`: null tested by `ffi::set`, writable.
        unsafe { ffi::set(out, info.suites.as_ptr()) };
        info.suites.len()
    })
}

/// `SSL_renegotiate_pending`: always 0 (no renegotiation).
#[unsafe(export_name = "opentls_libssl_SSL_renegotiate_pending")]
pub extern "C" fn SSL_renegotiate_pending(_s: *const Ssl) -> c_int {
    ffi::guard(0, || 0)
}

/// `SSL_waiting_for_async`: always 0 (no asynchronous job).
#[unsafe(export_name = "opentls_libssl_SSL_waiting_for_async")]
pub extern "C" fn SSL_waiting_for_async(_s: *mut Ssl) -> c_int {
    ffi::guard(0, || 0)
}

/// `SSL_get_all_async_fds`: 0, outputs untouched, as OpenSSL for a
/// connection without asynchronous job.
#[unsafe(export_name = "opentls_libssl_SSL_get_all_async_fds")]
pub extern "C" fn SSL_get_all_async_fds(
    _s: *mut Ssl,
    _fds: *mut c_int,
    _numfds: *mut usize,
) -> c_int {
    ffi::guard(0, || 0)
}

/// `SSL_get_changed_async_fds`: as [`SSL_get_all_async_fds`].
#[unsafe(export_name = "opentls_libssl_SSL_get_changed_async_fds")]
pub extern "C" fn SSL_get_changed_async_fds(
    _s: *mut Ssl,
    _addfd: *mut c_int,
    _numaddfds: *mut usize,
    _delfd: *mut c_int,
    _numdelfds: *mut usize,
) -> c_int {
    ffi::guard(0, || 0)
}

/// Records the refusal of an NPN callback.
#[track_caller]
fn npn_refused(func: &CStr) {
    raise_ssl(
        reason::BAD_EXTENSION,
        func,
        Some("NPN is not provided by OpenTLS (obsolete, never negotiated): use ALPN"),
    );
}

/// `SSL_CTX_npn_advertised_cb_func`.
pub type NpnAdvertisedCb =
    Option<unsafe extern "C" fn(*mut Ssl, *mut *const c_uchar, *mut c_uint, *mut c_void) -> c_int>;
/// `SSL_CTX_npn_select_cb_func`.
pub type NpnSelectCb = Option<
    unsafe extern "C" fn(
        *mut Ssl,
        *mut *mut c_uchar,
        *mut c_uchar,
        *const c_uchar,
        c_uint,
        *mut c_void,
    ) -> c_int,
>;

/// `SSL_CTX_set_next_protos_advertised_cb`: refused (error recorded), the
/// callback is never called.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_set_next_protos_advertised_cb")]
pub extern "C" fn SSL_CTX_set_next_protos_advertised_cb(
    _c: *mut SslCtx,
    cb: NpnAdvertisedCb,
    _arg: *mut c_void,
) {
    ffi::guard((), || {
        if cb.is_some() {
            npn_refused(c"SSL_CTX_set_next_protos_advertised_cb");
        }
    });
}

/// `SSL_CTX_set_next_proto_select_cb`: refused (error recorded), the callback
/// is never called.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_set_next_proto_select_cb")]
pub extern "C" fn SSL_CTX_set_next_proto_select_cb(
    _c: *mut SslCtx,
    cb: NpnSelectCb,
    _arg: *mut c_void,
) {
    ffi::guard((), || {
        if cb.is_some() {
            npn_refused(c"SSL_CTX_set_next_proto_select_cb");
        }
    });
}

/// `SSL_get0_next_proto_negotiated`: always none.
///
/// # Safety
///
/// `data`, `len`: null or writable.
#[unsafe(export_name = "opentls_libssl_SSL_get0_next_proto_negotiated")]
pub unsafe extern "C" fn SSL_get0_next_proto_negotiated(
    _s: *const Ssl,
    data: *mut *const c_uchar,
    len: *mut c_uint,
) {
    ffi::guard((), || {
        // SAFETY: (a)–(c) null tested by `ffi::set`, writable (contract).
        unsafe { ffi::set(data, core::ptr::null()) };
        // SAFETY: same.
        unsafe { ffi::set(len, 0) };
    });
}
