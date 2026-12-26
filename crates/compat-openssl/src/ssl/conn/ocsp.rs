//! Stapled OCSP (`status_request`) and handshake signatures through the C
//! ABI.
//!
//! - Client: `SSL_set_tlsext_status_type(s, TLSEXT_STATUSTYPE_ocsp)`
//!   requests stapling; the received response is returned by
//!   `SSL_get_tlsext_status_ocsp_resp`. The `SSL_CTX_set_tlsext_status_cb`
//!   callback is called after chain verification, **outside any borrow of
//!   the state**: it can read the peer certificate and its chain to verify
//!   the response. 0: rejection (`bad_certificate_status_response`,
//!   `invalid status response`); negative: error (`internal_error`,
//!   `ocsp callback failure`).
//! - Server: the same callback is called only if the client requests
//!   stapling; it sets the response with `SSL_set_tlsext_status_ocsp_resp`
//!   (`OPENSSL_malloc` buffer taken over by the library) and returns
//!   `SSL_TLSEXT_ERR_OK` (staple), `SSL_TLSEXT_ERR_NOACK` (nothing) or
//!   `SSL_TLSEXT_ERR_ALERT_FATAL`. During the callback, `SSL_get_certificate`
//!   returns the served certificate.
//! - Signatures: `SSL_get_peer_signature_type_nid`,
//!   `SSL_get_signature_type_nid`, and through `SSL_ctrl`
//!   `SSL_get_peer_signature_nid` / `SSL_get_signature_nid` (digest).
//!
//! The OCSP response is not interpreted by the library (like OpenSSL): the
//! callback must verify it. Size bounded (64 KiB).

use super::{Conn, Inner, Ssl, Stop, outer, ssl_mut, ssl_ref};
use crate::ffi;
use crate::ssl::ctx::ctx_ref;
use crate::ssl::raise_ssl;
use core::ffi::{c_int, c_long, c_void};
use std::time::Instant;
use tls_proto::Error;
use tls_proto::alert::AlertDescription;
use tls_proto::sign::{CertifiedKey, OcspResponder};
use tls_proto::sigs::SignatureScheme;
use tls_proto::step::Completion;

/// `TLSEXT_STATUSTYPE_ocsp`.
pub(crate) const STATUSTYPE_OCSP: c_long = 1;
/// `SSL_CTRL_GET_TLSEXT_STATUS_REQ_OCSP_RESP`.
pub(super) const CTRL_GET_OCSP_RESP: c_int = 70;
/// `SSL_CTRL_SET_TLSEXT_STATUS_REQ_OCSP_RESP`.
pub(super) const CTRL_SET_OCSP_RESP: c_int = 71;
/// `SSL_CTRL_GET_PEER_SIGNATURE_NID`.
pub(super) const CTRL_GET_PEER_SIGNATURE_NID: c_int = 108;
/// `SSL_CTRL_GET_SIGNATURE_NID`.
pub(super) const CTRL_GET_SIGNATURE_NID: c_int = 132;
/// Largest OCSP response accepted.
const MAX_OCSP: usize = 64 * 1024;

/// `SSL_TLSEXT_ERR_OK`.
const TLSEXT_ERR_OK: c_int = 0;
/// `SSL_TLSEXT_ERR_ALERT_FATAL`.
const TLSEXT_ERR_ALERT_FATAL: c_int = 2;

/// `SSL_R_INVALID_STATUS_RESPONSE`.
const R_INVALID_STATUS_RESPONSE: c_int = 328;
/// `SSL_R_OCSP_CALLBACK_FAILURE`.
const R_OCSP_CALLBACK_FAILURE: c_int = 305;
/// `SSL_R_CLIENTHELLO_TLSEXT`.
const R_CLIENTHELLO_TLSEXT: c_int = 226;

/// OCSP callback (`SSL_CTX_set_tlsext_status_cb`).
pub(crate) type StatusCb = Option<unsafe extern "C" fn(*mut Ssl, *mut c_void) -> c_int>;

/// Callback and argument of the current context.
fn status_cb(inner: &Inner) -> (StatusCb, usize) {
    // SAFETY: context held by the connection.
    unsafe { ctx_ref(inner.sh().ctx.get()) }.map_or((None, 0), |c| c.status_cb)
}

impl Inner {
    /// Client: received stapled response, kept for
    /// `SSL_get_tlsext_status_ocsp_resp`.
    pub(super) fn keep_stapled(&self, resp: Option<&[u8]>) {
        *self.sh().ocsp_resp.borrow_mut() = resp.map(|r| r.get(..MAX_OCSP).unwrap_or(r).to_vec());
    }

    /// Client: does the `completion` verification wait for the OCSP callback?
    /// If so, it is set aside and the operation stops (`Stop::Status`) so the
    /// callback can be called outside the borrow.
    pub(super) fn defer_for_status(&mut self, completion: Completion) -> Result<Completion, Stop> {
        let wanted = (self.wants_status_cb() || self.ct_wanted())
            && matches!(completion, Completion::Verified(Ok(())));
        if wanted {
            self.status_wait = Some(completion);
            return Err(Stop::Status);
        }
        Ok(completion)
    }

    /// Client: OCSP status callback to call after the verification?
    fn wants_status_cb(&self) -> bool {
        self.s.status_type == STATUSTYPE_OCSP && status_cb(self).0.is_some()
    }

    /// Completes the set-aside verification with the callback's verdict;
    /// `false` if the handshake fails (error recorded).
    fn finish_status(&mut self, completion: Completion, rc: c_int) -> bool {
        let func = c"tls_process_initial_server_flight";
        let completion = if rc > 0 {
            completion
        } else {
            let (r, alert, why) = if rc == 0 {
                (
                    R_INVALID_STATUS_RESPONSE,
                    AlertDescription::BadCertificateStatusResponse,
                    "OCSP response refused by the callback",
                )
            } else {
                (
                    R_OCSP_CALLBACK_FAILURE,
                    AlertDescription::InternalError,
                    "OCSP callback failure",
                )
            };
            raise_ssl(r, func, None);
            self.verify_reported = true;
            Completion::Verified(Err(Error::protocol(alert, why)))
        };
        let now = Instant::now();
        let r = match &mut self.conn {
            Some(c) => c.c().complete_operation(completion),
            None => self
                .dtls_conn_mut()
                .map_or(Ok(()), |d| d.complete_operation(now, completion)),
        };
        match r {
            Ok(()) => true,
            Err(e) => {
                let _ = match self.conn {
                    Some(_) => self.fatal(&e, func),
                    None => self.dtls_fatal(&e, func),
                };
                self.last_error = super::ERROR_SSL;
                false
            }
        }
    }

    /// Signature scheme of the peer (`peer`) or local.
    fn signature_scheme(&self, peer: bool) -> Option<SignatureScheme> {
        match (&self.conn, self.dtls_conn()) {
            (Some(c), _) => on_conn!(c, |x| if peer {
                x.peer_signature_scheme()
            } else {
                x.local_signature_scheme()
            }),
            (None, Some(d)) => {
                if peer {
                    d.peer_signature_scheme()
                } else {
                    d.local_signature_scheme()
                }
            }
            (None, None) => None,
        }
    }

    /// `SSL_ctrl` for OCSP responses and signatures (outside callbacks).
    ///
    /// # Safety
    ///
    /// `parg`: writable `int *` for signatures.
    pub(super) unsafe fn sig_ctrl(&self, cmd: c_int, parg: *mut c_void) -> c_long {
        let peer = cmd == CTRL_GET_PEER_SIGNATURE_NID;
        match self.signature_scheme(peer).and_then(nids) {
            Some((_, hash)) if !parg.is_null() => {
                // SAFETY: writable `int *` (macro contract).
                unsafe { parg.cast::<c_int>().write_unaligned(hash) };
                1
            }
            _ => 0,
        }
    }
}

/// Calls `op` with the state borrowed; if a verification waits for the
/// client's OCSP callback, calls it with the state released, completes the
/// verification and reruns `op` (or returns `failed` if the handshake
/// fails).
///
/// # Safety
///
/// `p`: null or a valid connection.
pub(super) unsafe fn with_status<R>(
    p: *const Ssl,
    mut op: impl FnMut(&mut Inner) -> R,
    failed: R,
) -> Option<R> {
    loop {
        // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let mut x = unsafe { ssl_mut(p) }?;
        let r = op(&mut x);
        let Some(completion) = x.status_wait.take() else {
            return Some(r);
        };
        let (cb, arg) = status_cb(&x);
        let ocsp = x.wants_status_cb();
        drop(x);
        let rc = match cb {
            // SAFETY: application callback, state released; argument supplied by
            // the application.
            Some(cb) if ocsp => unsafe { cb(p.cast_mut(), arg as *mut c_void) },
            _ => 1,
        };
        // Certificate Transparency after the OCSP callback (OpenSSL's
        // `tls_process_initial_server_flight` order).
        let completion = if rc > 0 {
            // SAFETY: `p`: valid connection (contract), state released.
            unsafe { super::ct::run(p, completion) }?
        } else {
            completion
        };
        // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if !unsafe { ssl_mut(p) }?.finish_status(completion, rc) {
            return Some(failed);
        }
    }
}

/// Server: OCSP response requested from the application callback.
pub(super) struct CbResponder {
    /// `SSL *` (address).
    pub(super) ssl: usize,
    /// Originating context (address).
    pub(super) orig_ctx: usize,
    /// Connection certificate (address), served without a context switch.
    pub(super) cert: usize,
}

impl OcspResponder for CbResponder {
    fn response(&self, _: &CertifiedKey) -> Result<Option<Vec<u8>>, Error> {
        let ssl = self.ssl as *mut Ssl;
        // SAFETY: the `SSL` lives during its handshake; shared access.
        let Some(o) = (unsafe { outer(ssl) }) else {
            return Ok(None);
        };
        let ctx = o.sh.ctx.get();
        // SAFETY: current context held by the connection.
        let Some(c) = (unsafe { ctx_ref(ctx) }) else {
            return Ok(None);
        };
        let (Some(cb), arg) = c.status_cb else {
            return Ok(None);
        };
        // Served certificate (context switched by the server name callback: its
        // own).
        let cert = if ctx as usize == self.orig_ctx {
            self.cert as *mut crate::x509::X509
        } else {
            c.s.cert
        };
        o.sh.cb_cert.set(cert);
        *o.sh.ocsp_resp.borrow_mut() = None;
        // SAFETY: application callback, with the connection and its
        // argument.
        let rc = unsafe { cb(ssl, arg as *mut c_void) };
        o.sh.cb_cert.set(core::ptr::null_mut());
        match rc {
            TLSEXT_ERR_OK => Ok(o.sh.ocsp_resp.borrow().clone()),
            TLSEXT_ERR_ALERT_FATAL => {
                raise_ssl(R_CLIENTHELLO_TLSEXT, c"tls_handle_status_request", None);
                Err(Error::protocol(
                    AlertDescription::InternalError,
                    "server OCSP callback: refusal",
                ))
            }
            _ => Ok(None),
        }
    }
}

/// `SSL_ctrl` for OCSP responses, usable during a callback (shared state):
/// `None` if `cmd` is not one of them.
///
/// # Safety
///
/// `s`: null or a valid connection; `parg` depends on the command.
pub(super) unsafe fn ocsp_ctrl(
    s: *mut Ssl,
    cmd: c_int,
    larg: c_long,
    parg: *mut c_void,
) -> Option<c_long> {
    if cmd != CTRL_GET_OCSP_RESP && cmd != CTRL_SET_OCSP_RESP {
        return None;
    }
    // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    let Some(o) = (unsafe { outer(s) }) else {
        return Some(0);
    };
    if cmd == CTRL_GET_OCSP_RESP {
        let r = o.sh.ocsp_resp.borrow();
        let (ptr, len) = r.as_ref().map_or((core::ptr::null(), -1), |v| {
            (v.as_ptr(), c_long::try_from(v.len()).unwrap_or(-1))
        });
        if !parg.is_null() {
            // SAFETY: writable `unsigned char **` (`SSL_get_tlsext_status_ocsp_resp`
            // contract); data lives with the connection until replaced.
            unsafe { parg.cast::<*const u8>().write_unaligned(ptr) };
        }
        return Some(len);
    }
    // SET: `OPENSSL_malloc` buffer handed over by the application.
    let len = usize::try_from(larg).unwrap_or(0);
    // SAFETY: buffer readable for `larg` bytes (contract).
    let data = unsafe { ffi::bytes(parg.cast_const().cast(), len) }.map(<[u8]>::to_vec);
    // SAFETY: buffer handed over, allocated by `OPENSSL_malloc` (null
    // accepted).
    unsafe { crate::mem::CRYPTO_free(parg, core::ptr::null(), 0) };
    match data {
        Some(d) if d.len() <= MAX_OCSP => {
            *o.sh.ocsp_resp.borrow_mut() = (!parg.is_null()).then_some(d);
            Some(1)
        }
        _ => Some(0),
    }
}

/// OpenSSL NIDs (signature type, digest) of a scheme.
fn nids(s: SignatureScheme) -> Option<(c_int, c_int)> {
    const EC: c_int = 408;
    const PSS: c_int = 912;
    const SHA256: c_int = 672;
    const SHA384: c_int = 673;
    const SHA512: c_int = 674;
    Some(match s {
        SignatureScheme::EcdsaP256Sha256 => (EC, SHA256),
        SignatureScheme::EcdsaP384Sha384 => (EC, SHA384),
        SignatureScheme::RsaPssRsaeSha256 | SignatureScheme::RsaPssPssSha256 => (PSS, SHA256),
        SignatureScheme::RsaPssRsaeSha384 | SignatureScheme::RsaPssPssSha384 => (PSS, SHA384),
        SignatureScheme::RsaPssRsaeSha512 | SignatureScheme::RsaPssPssSha512 => (PSS, SHA512),
        SignatureScheme::Ed25519 => (1087, 0),
        SignatureScheme::Ed448 => (1088, 0),
        SignatureScheme::MlDsa44 => (1457, 0),
        SignatureScheme::MlDsa65 => (1458, 0),
        SignatureScheme::MlDsa87 => (1459, 0),
        SignatureScheme::SlhDsa(_)
        | SignatureScheme::CompositeMlDsa(_)
        | SignatureScheme::FnDsa(_) => return None,
    })
}

/// Signature type (`SSL_get_*_signature_type_nid`).
///
/// # Safety
///
/// `s`: null or a valid connection; `pnid` null or writable.
unsafe fn type_nid(s: *const Ssl, pnid: *mut c_int, peer: bool) -> c_int {
    // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    match unsafe { ssl_ref(s) }
        .and_then(|x| x.signature_scheme(peer))
        .and_then(nids)
    {
        Some((t, _)) => {
            // SAFETY: (a) `pnid`: nullness tested by `ffi::set`, unaligned
            // write; (b) writable for one value (C contract); (c) exclusive
            // during the call.
            unsafe { ffi::set(pnid, t) };
            1
        }
        None => 0,
    }
}

/// `SSL_get_peer_signature_type_nid`: type of the peer's signature.
///
/// # Safety
///
/// `s`: null or a valid connection; `pnid` null or writable.
#[unsafe(export_name = "opentls_libssl_SSL_get_peer_signature_type_nid")]
pub unsafe extern "C" fn SSL_get_peer_signature_type_nid(s: *const Ssl, pnid: *mut c_int) -> c_int {
    // SAFETY: (a)–(c) the pointer arguments come unchanged from this function's
    // caller: its `# Safety` contract (pointers null or valid for their
    // lengths, exclusive access for the call) covers that of `type_nid`.
    ffi::guard(0, || unsafe { type_nid(s, pnid, true) })
}

/// `SSL_get_signature_type_nid`: type of our signature.
///
/// # Safety
///
/// `s`: null or a valid connection; `pnid` null or writable.
#[unsafe(export_name = "opentls_libssl_SSL_get_signature_type_nid")]
pub unsafe extern "C" fn SSL_get_signature_type_nid(s: *const Ssl, pnid: *mut c_int) -> c_int {
    // SAFETY: (a)–(c) the pointer arguments come unchanged from this function's
    // caller: its `# Safety` contract (pointers null or valid for their
    // lengths, exclusive access for the call) covers that of `type_nid`.
    ffi::guard(0, || unsafe { type_nid(s, pnid, false) })
}
