//! TLS 1.3 post-handshake client authentication through the C ABI (RFC 8446
//! §4.2.6, §4.6.2; decisions.md §1.28): `SSL_CTX_set_post_handshake_auth`,
//! `SSL_set_post_handshake_auth` (client: offer the extension) and
//! `SSL_verify_client_post_handshake` (server: send a `CertificateRequest`).
//!
//! The protocol lives in `tls-proto`; this layer only maps OpenSSL's flags
//! and error cases:
//!
//! - client: with the flag set, `post_handshake_auth` is offered in TLS 1.3
//!   (never QUIC nor DTLS); a request is answered while reading
//!   (`SSL_read`...) with the certificate of `SSL_use_certificate` /
//!   `SSL_CTX_set_client_cert_cb`, like the in-handshake case;
//! - server: `SSL_verify_client_post_handshake` checks OpenSSL's cases in
//!   its order (`WRONG_SSL_VERSION`, `NOT_SERVER`, `STILL_IN_INIT`,
//!   `EXTENSION_NOT_RECEIVED`, `STILL_IN_INIT` (request not sent yet) /
//!   `REQUEST_SENT`,
//!   `INVALID_CONFIG` without `SSL_VERIFY_PEER` or with
//!   `SSL_VERIFY_CLIENT_ONCE` after a first request), then queues the
//!   request, which leaves at the next `SSL_do_handshake`, `SSL_write` or
//!   `SSL_read`. The answer is processed while reading and verified like
//!   the in-handshake chain (store, verify callback, `SSL_get_verify_result`,
//!   `SSL_get0_peer_certificate`); `SSL_VERIFY_FAIL_IF_NO_PEER_CERT` (read
//!   at request time) turns an empty answer into `certificate_required`.
//!   `SSL_VERIFY_POST_HANDSHAKE` suppresses the in-handshake request in
//!   TLS 1.3. A zero-length `SSL_read` / `SSL_peek` waits for the pending
//!   answer (mod_ssl's `SSL_peek(ssl, buf, 0)`).
//!
//! Differences: the request is queued in the connection at once (OpenSSL
//! builds it at the next `SSL_do_handshake`); `SSL_in_init` stays 0 in the
//! meantime. After a complete answer, the server issues new session
//! tickets as OpenSSL (`SSL_CTX_set_num_tickets`; decisions.md §1.29),
//! whose session carries the client certificate.

use super::{Conn, ERROR_NONE, Inner, Role, Ssl, Stop, ssl_mut, ssl_settings};
use crate::ffi;
use crate::ssl::ctx::{SslCtx, VERIFY_FAIL_IF_NO_PEER_CERT, VERIFY_PEER, ctx_settings};
use crate::ssl::{raise_ssl, raise_tls};
use core::cell::RefMut;
use core::ffi::{CStr, c_int};
use std::sync::Arc;
use tls_proto::suites::ProtocolVersion;

/// `SSL_VERIFY_CLIENT_ONCE`.
pub(crate) const VERIFY_CLIENT_ONCE: c_int = 4;
/// `SSL_VERIFY_POST_HANDSHAKE`.
pub(crate) const VERIFY_POST_HANDSHAKE: c_int = 8;

/// `SSL_R_*` reasons of `SSL_verify_client_post_handshake`.
mod reason {
    use core::ffi::c_int;
    /// `SSL_R_STILL_IN_INIT`.
    pub(super) const STILL_IN_INIT: c_int = 121;
    /// `SSL_R_WRONG_SSL_VERSION`.
    pub(super) const WRONG_SSL_VERSION: c_int = 266;
    /// `SSL_R_EXTENSION_NOT_RECEIVED`.
    pub(super) const EXTENSION_NOT_RECEIVED: c_int = 279;
    /// `SSL_R_INVALID_CONFIG`.
    pub(super) const INVALID_CONFIG: c_int = 283;
    /// `SSL_R_NOT_SERVER`.
    pub(super) const NOT_SERVER: c_int = 284;
    /// `SSL_R_REQUEST_SENT`.
    pub(super) const REQUEST_SENT: c_int = 286;
}

/// Post-handshake answers received by a server connection (changes when the
/// peer chain is replaced).
pub(super) fn answers(c: &Conn) -> u32 {
    match c {
        Conn::Server(s) => s.post_handshake_auth_answers(),
        Conn::Client(_) => 0,
    }
}

/// Zero-length `SSL_read` / `SSL_peek`: processes a pending post-handshake
/// answer (server), otherwise returns 0 at once.
pub(super) fn read_nothing(mut x: RefMut<'_, Inner>) -> Result<usize, c_int> {
    let func = c"ssl3_read_bytes";
    if let Err(s) = x.pha_wait(func) {
        return Err(x.stop(s, func));
    }
    x.last_error = ERROR_NONE;
    Ok(0)
}

impl Inner {
    /// Server waiting for a post-handshake answer?
    fn pha_pending(&self) -> bool {
        matches!(&self.conn, Some(Conn::Server(s)) if s.post_handshake_auth_pending())
    }

    /// Advances the connection until the pending post-handshake answer is
    /// processed (nothing if none).
    fn pha_wait(&mut self, func: &CStr) -> Result<(), Stop> {
        while self.pha_pending() {
            self.flush()?;
            if self.run_pending(func)? {
                continue;
            }
            if self.inbuf.is_empty() {
                self.fill()?;
            }
            self.feed(func)?;
        }
        self.flush()
    }

    /// `SSL_verify_client_post_handshake`.
    fn verify_client_post_handshake(&mut self) -> c_int {
        let func = c"SSL_verify_client_post_handshake";
        let tls13 = self.dtls.is_none()
            && self.conn.as_ref().is_some_and(|c| {
                on_conn!(c, |x| x.protocol_version()) == Some(ProtocolVersion::Tls13)
            });
        if !tls13 {
            raise_ssl(reason::WRONG_SSL_VERSION, func, None);
            return 0;
        }
        if self.sh().role.get() != Role::Server {
            raise_ssl(reason::NOT_SERVER, func, None);
            return 0;
        }
        if self.handshaking() {
            raise_ssl(reason::STILL_IN_INIT, func, None);
            return 0;
        }
        let mode = self.s.verify_mode;
        let names = super::client_ca_names(self.sh());
        let generation = super::late::trust_generation(self.sh());
        let unsent = !self.out.is_empty();
        let Some(Conn::Server(s)) = &mut self.conn else {
            raise_ssl(reason::NOT_SERVER, func, None);
            return 0;
        };
        if !s.post_handshake_auth_offered() {
            raise_ssl(reason::EXTENSION_NOT_RECEIVED, func, None);
            return 0;
        }
        if s.post_handshake_auth_pending() {
            // OpenSSL is "in init" until SSL_do_handshake sends the request.
            let r = if unsent || s.wants_write() {
                reason::STILL_IN_INIT
            } else {
                reason::REQUEST_SENT
            };
            raise_ssl(r, func, None);
            return 0;
        }
        // OpenSSL's `send_certificate_request`.
        if mode & VERIFY_PEER == 0
            || (mode & VERIFY_CLIENT_ONCE != 0 && s.certificate_requests_sent() > 0)
        {
            raise_ssl(reason::INVALID_CONFIG, func, None);
            return 0;
        }
        let verifier = Arc::new(super::Defer {
            mandatory: mode & VERIFY_FAIL_IF_NO_PEER_CERT != 0,
            generation,
        });
        let refs: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
        match s.request_client_auth(verifier, &refs) {
            Ok(()) => 1,
            Err(tls_proto::Error::InvalidConfig(why)) => {
                raise_ssl(reason::INVALID_CONFIG, func, Some(why));
                0
            }
            Err(e) => {
                raise_tls(&e, func);
                0
            }
        }
    }
}

/// `SSL_CTX_set_post_handshake_auth`: client offers post-handshake
/// authentication (`val` non-zero).
///
/// # Safety
///
/// `c`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_set_post_handshake_auth")]
pub unsafe extern "C" fn SSL_CTX_set_post_handshake_auth(c: *mut SslCtx, val: c_int) {
    ffi::guard((), || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if let Some(s) = unsafe { ctx_settings(c) } {
            s.post_handshake_auth = val != 0;
        }
    });
}

/// `SSL_set_post_handshake_auth`: like [`SSL_CTX_set_post_handshake_auth`]
/// for one connection (read when its `ClientHello` is built).
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_set_post_handshake_auth")]
pub unsafe extern "C" fn SSL_set_post_handshake_auth(s: *mut Ssl, val: c_int) {
    ffi::guard((), || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if let Some(mut st) = unsafe { ssl_settings(s) } {
            st.post_handshake_auth = val != 0;
        }
    });
}

/// `SSL_verify_client_post_handshake`: 1 if a `CertificateRequest` is
/// queued, 0 with an error otherwise (see the module documentation).
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_verify_client_post_handshake")]
pub unsafe extern "C" fn SSL_verify_client_post_handshake(s: *mut Ssl) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        unsafe { ssl_mut(s) }.map_or(0, |mut x| x.verify_client_post_handshake())
    })
}
