//! `SSL_CTX` extensions for the v1 target programs (decisions.md §1.28):
//! session cache callbacks and timeout, `ClientHello` and certificate
//! callbacks, ticket key callbacks, message callback, verification
//! parameters, security level, client CA list helpers.
//!
//! Settings copied into each `SSL` live in `SettingsV1` (field `v1` of
//! `Settings`); context-wide state (session cache, callbacks consulted by
//! the original context) in `CtxV1` (field `v1` of `SslCtx`).
//!
//! Intended deviations from OpenSSL 4.0:
//! - the security level is recorded and returned but changes nothing: the
//!   OpenTLS policy (CLAUDE.md §0.2) is stricter than level 2 and is
//!   applied whatever the level;
//! - `SSL_CTX_set_default_read_buffer_len` is recorded only (records are
//!   read in 16 KiB chunks);
//! - ticket key callbacks: the application initialises its AES-CBC key and
//!   its HMAC key as with OpenSSL, but the ticket is sealed with
//!   AES-256-GCM under a key derived from both (`tls_proto::ticket::
//!   AeadTicketer::derived`); the tickets are therefore not readable by an
//!   OpenSSL server holding the same key file (AES-CBC is reserved for
//!   PBES2, decisions.md §1.12).

use super::conn::Ssl;
use super::ctx::{SslCtx, ctx_mut, ctx_ref, ctx_settings};
use super::session::SslSession;
use crate::ffi;
use crate::x509::X509;
use crate::x509_vfy::Param;
use core::ffi::{c_int, c_long, c_uchar, c_void};
use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, Ordering};

/// `SSL_CTX_set_cert_cb` / `SSL_set_cert_cb` callback.
pub type CertCb = Option<unsafe extern "C" fn(*mut Ssl, *mut c_void) -> c_int>;
/// `SSL_CTX_set_msg_callback` callback.
pub type MsgCb =
    Option<unsafe extern "C" fn(c_int, c_int, c_int, *const c_void, usize, *mut Ssl, *mut c_void)>;
/// `SSL_client_hello_cb_fn`.
pub type ClientHelloCb = Option<unsafe extern "C" fn(*mut Ssl, *mut c_int, *mut c_void) -> c_int>;
/// `new_session_cb` of `SSL_CTX_sess_set_new_cb`.
pub type NewSessionCb = Option<unsafe extern "C" fn(*mut Ssl, *mut SslSession) -> c_int>;
/// `get_session_cb` of `SSL_CTX_sess_set_get_cb`.
pub type GetSessionCb =
    Option<unsafe extern "C" fn(*mut Ssl, *const c_uchar, c_int, *mut c_int) -> *mut SslSession>;
/// `remove_session_cb` of `SSL_CTX_sess_set_remove_cb`.
pub type RemoveSessionCb = Option<unsafe extern "C" fn(*mut SslCtx, *mut SslSession)>;
/// `SSL_CTX_set_tlsext_ticket_key_evp_cb` callback.
pub type TicketKeyEvpCb = unsafe extern "C" fn(
    *mut Ssl,
    *mut c_uchar,
    *mut c_uchar,
    *mut crate::cipher::EvpCipherCtx,
    *mut crate::mac::EvpMacCtx,
    c_int,
) -> c_int;
/// Legacy `SSL_CTX_set_tlsext_ticket_key_cb` callback (`HMAC_CTX`).
pub type TicketKeyHmacCb = unsafe extern "C" fn(
    *mut Ssl,
    *mut c_uchar,
    *mut c_uchar,
    *mut crate::cipher::EvpCipherCtx,
    *mut crate::hmac::HmacCtx,
    c_int,
) -> c_int;

/// Application ticket key callback.
#[derive(Clone, Copy)]
pub(crate) enum TicketKeyCb {
    /// `EVP_MAC_CTX` form.
    Evp(TicketKeyEvpCb),
    /// Legacy `HMAC_CTX` form (`SSL_CTRL_SET_TLSEXT_TICKET_KEY_CB`).
    Hmac(TicketKeyHmacCb),
}

/// `SSL_CTRL_SET_MSG_CALLBACK_ARG`.
const CTRL_SET_MSG_CALLBACK_ARG: c_int = 16;
/// `SSL_CTRL_SESS_NUMBER`.
const CTRL_SESS_NUMBER: c_int = 20;
/// `SSL_CTRL_GET_READ_AHEAD`.
const CTRL_GET_READ_AHEAD: c_int = 40;
/// `SSL_CTRL_SET_READ_AHEAD`.
const CTRL_SET_READ_AHEAD: c_int = 41;
/// `SSL_CTRL_SET_SESS_CACHE_SIZE`.
const CTRL_SET_SESS_CACHE_SIZE: c_int = 42;
/// `SSL_CTRL_GET_SESS_CACHE_SIZE`.
const CTRL_GET_SESS_CACHE_SIZE: c_int = 43;
/// `SSL_CTRL_SET_TLSEXT_TICKET_KEY_CB`.
const CTRL_SET_TLSEXT_TICKET_KEY_CB: c_int = 72;
/// `SSL_SESSION_CACHE_MAX_SIZE_DEFAULT`.
pub(crate) const CACHE_SIZE_DEFAULT: c_long = 1024 * 20;
/// Default session timeout of the TLS methods (2 hours).
pub(crate) const DEFAULT_TIMEOUT: c_long = 7200;
/// Default security level of OpenSSL 4.0.
const DEFAULT_SECURITY_LEVEL: c_int = 2;

/// Settings copied from the context into each connection.
#[derive(Clone)]
pub(crate) struct SettingsV1 {
    /// Session context (`SSL_CTX_set_session_id_context`).
    pub(crate) sid_ctx: Vec<u8>,
    /// Security level (recorded only).
    pub(crate) security_level: c_int,
    /// Certificate callback and its argument (address).
    pub(crate) cert_cb: (CertCb, usize),
    /// Message callback and its argument (address).
    pub(crate) msg_cb: (MsgCb, usize),
    /// `SSL_set_read_ahead` (recorded only).
    pub(crate) read_ahead: bool,
    /// `SSL_set_quiet_shutdown`: `SSL_shutdown` sends no `close_notify`.
    pub(crate) quiet_shutdown: bool,
}

impl Default for SettingsV1 {
    fn default() -> Self {
        Self {
            sid_ctx: Vec::new(),
            security_level: DEFAULT_SECURITY_LEVEL,
            cert_cb: (None, 0),
            msg_cb: (None, 0),
            read_ahead: false,
            quiet_shutdown: false,
        }
    }
}

/// `SSL_ctrl` / `SSL_CTX_ctrl` commands acting on [`SettingsV1`].
pub(crate) fn settings_ctrl(
    s: &mut SettingsV1,
    cmd: c_int,
    larg: c_long,
    parg: *mut c_void,
) -> Option<c_long> {
    Some(match cmd {
        CTRL_SET_MSG_CALLBACK_ARG => {
            s.msg_cb.1 = parg as usize;
            1
        }
        CTRL_GET_READ_AHEAD => c_long::from(s.read_ahead),
        CTRL_SET_READ_AHEAD => {
            let old = c_long::from(s.read_ahead);
            s.read_ahead = larg != 0;
            old
        }
        _ => return None,
    })
}

/// Server session cache of a context.
pub(crate) struct Cache {
    /// Sessions by identifier (one reference each), in insertion order.
    pub(crate) entries: Vec<(Vec<u8>, *mut SslSession)>,
    /// Maximum number of sessions (0: unbounded).
    pub(crate) max: usize,
}

/// Context-wide state.
pub(crate) struct CtxV1 {
    /// Session timeout (s).
    pub(crate) timeout: AtomicI64,
    /// Internal session cache.
    pub(crate) cache: Mutex<Cache>,
    /// `SSL_CTX_sess_set_new_cb`.
    pub(crate) new_cb: NewSessionCb,
    /// `SSL_CTX_sess_set_get_cb`.
    pub(crate) get_cb: GetSessionCb,
    /// `SSL_CTX_sess_set_remove_cb`.
    pub(crate) remove_cb: RemoveSessionCb,
    /// Ticket key callback.
    pub(crate) ticket_key_cb: Option<TicketKeyCb>,
    /// `ClientHello` callback and its argument (address).
    pub(crate) client_hello_cb: (ClientHelloCb, usize),
    /// `SSL_CTX_add_custom_ext` (extension 18 only).
    pub(crate) custom_sct: Option<super::conn::CustomSct>,
    /// `SSL_CTX_set_default_read_buffer_len` (recorded only).
    pub(crate) read_buffer_len: usize,
    /// Verification parameters (`SSL_CTX_get0_param`), owned.
    pub(crate) param: *mut Param,
}

impl CtxV1 {
    /// OpenSSL 4.0 defaults.
    pub(crate) fn new() -> Self {
        Self {
            timeout: AtomicI64::new(DEFAULT_TIMEOUT),
            cache: Mutex::new(Cache {
                entries: Vec::new(),
                max: usize::try_from(CACHE_SIZE_DEFAULT).unwrap_or(0),
            }),
            new_cb: None,
            get_cb: None,
            remove_cb: None,
            ticket_key_cb: None,
            client_hello_cb: (None, 0),
            custom_sct: None,
            read_buffer_len: 0,
            // SAFETY: null source: fresh parameters.
            param: unsafe { crate::x509_vfy::param_dup(core::ptr::null()) },
        }
    }

    /// Session timeout (s).
    pub(crate) fn timeout(&self) -> c_long {
        self.timeout.load(Ordering::Relaxed)
    }
}

impl Drop for CtxV1 {
    fn drop(&mut self) {
        // SAFETY: (a)–(c) parameters owned by the context, not used
        // afterwards.
        unsafe { crate::x509_vfy::X509_VERIFY_PARAM_free(self.param) };
        let entries = self
            .cache
            .get_mut()
            .map(|c| core::mem::take(&mut c.entries))
            .unwrap_or_default();
        for (_, s) in entries {
            // SAFETY: (a)–(c) reference held by the cache.
            unsafe { super::session::SSL_SESSION_free(s) };
        }
    }
}

/// `SSL_CTX_ctrl` commands of this module (session cache size and count).
pub(crate) fn ctx_ctrl(c: &mut SslCtx, cmd: c_int, larg: c_long) -> Option<c_long> {
    let mut cache = c.v1.cache.lock().ok()?;
    Some(match cmd {
        CTRL_SET_SESS_CACHE_SIZE => {
            if larg < 0 {
                return Some(0);
            }
            let old = c_long::try_from(cache.max).unwrap_or(c_long::MAX);
            cache.max = usize::try_from(larg).unwrap_or(0);
            old
        }
        CTRL_GET_SESS_CACHE_SIZE => c_long::try_from(cache.max).unwrap_or(c_long::MAX),
        CTRL_SESS_NUMBER => c_long::try_from(cache.entries.len()).unwrap_or(c_long::MAX),
        _ => return None,
    })
}

/// `SSL_CTX_callback_ctrl` commands of this module (legacy ticket key
/// callback).
pub(crate) fn ctx_callback_ctrl(
    c: &mut SslCtx,
    cmd: c_int,
    fp: Option<unsafe extern "C" fn()>,
) -> Option<c_long> {
    match cmd {
        CTRL_SET_TLSEXT_TICKET_KEY_CB => {
            c.v1.ticket_key_cb = fp.map(|f| {
                // SAFETY: the caller passes a `HMAC_CTX` ticket key callback
                // (`SSL_CTX_set_tlsext_ticket_key_cb` contract): same
                // representation, real signature restored.
                TicketKeyCb::Hmac(unsafe {
                    core::mem::transmute::<unsafe extern "C" fn(), TicketKeyHmacCb>(f)
                })
            });
            Some(1)
        }
        _ => None,
    }
}

/// Defines an exported `SSL_CTX` setter storing a value in [`CtxV1`].
macro_rules! ctx_set {
    ($(#[$doc:meta])* $name:ident, $ty:ty, |$c:ident, $v:ident| $body:expr) => {
        $(#[$doc])*
        ///
        /// # Safety
        ///
        /// `ctx`: null or a valid context with no concurrent use.
        #[unsafe(export_name = concat!("opentls_libssl_", stringify!($name)))]
        pub unsafe extern "C" fn $name(ctx: *mut SslCtx, $v: $ty) {
            ffi::guard((), || {
                // SAFETY: (a)–(c) null or a valid context, exclusive during
                // the call (C contract).
                if let Some($c) = unsafe { ctx_mut(ctx) } {
                    $body;
                }
            })
        }
    };
}

ctx_set!(
    /// `SSL_CTX_sess_set_new_cb`.
    SSL_CTX_sess_set_new_cb, NewSessionCb, |c, cb| c.v1.new_cb = cb
);
ctx_set!(
    /// `SSL_CTX_sess_set_get_cb`.
    SSL_CTX_sess_set_get_cb, GetSessionCb, |c, cb| c.v1.get_cb = cb
);
ctx_set!(
    /// `SSL_CTX_sess_set_remove_cb`.
    SSL_CTX_sess_set_remove_cb, RemoveSessionCb, |c, cb| c.v1.remove_cb = cb
);
ctx_set!(
    /// `SSL_CTX_set_msg_callback` (argument: `SSL_CTX_set_msg_callback_arg`).
    SSL_CTX_set_msg_callback, MsgCb, |c, cb| c.s.v1.msg_cb.0 = cb
);
ctx_set!(
    /// `SSL_CTX_set_security_level`: recorded (the OpenTLS policy applies
    /// whatever the level).
    SSL_CTX_set_security_level, c_int, |c, level| c.s.v1.security_level = level
);
ctx_set!(
    /// `SSL_CTX_set_default_read_buffer_len`: recorded only.
    SSL_CTX_set_default_read_buffer_len, usize, |c, len| c.v1.read_buffer_len = len
);

/// `SSL_CTX_set_client_hello_cb`: called on each `ClientHello`, before
/// any negotiation; may switch context (`SSL_set_SSL_CTX`) and read the
/// extensions (`SSL_client_hello_get0_ext`). `SSL_CLIENT_HELLO_RETRY` is
/// not supported (no suspension): treated as a failure.
///
/// # Safety
///
/// `c`: null or a valid context with no concurrent use.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_set_client_hello_cb")]
pub unsafe extern "C" fn SSL_CTX_set_client_hello_cb(
    c: *mut SslCtx,
    cb: ClientHelloCb,
    arg: *mut c_void,
) {
    ffi::guard((), || {
        // SAFETY: (a)–(c) null or a valid context, exclusive (C contract).
        if let Some(c) = unsafe { ctx_mut(c) } {
            c.v1.client_hello_cb = (cb, arg as usize);
        }
    })
}

/// `SSL_CTX_set_cert_cb`: called on the server after the server name
/// callback, before the certificate is chosen; may set the certificate
/// (`SSL_use_certificate`, `SSL_use_PrivateKey`, `SSL_use_cert_and_key`).
/// Returning 0 aborts the handshake (`internal_error`).
///
/// # Safety
///
/// `c`: null or a valid context with no concurrent use.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_set_cert_cb")]
pub unsafe extern "C" fn SSL_CTX_set_cert_cb(c: *mut SslCtx, cb: CertCb, arg: *mut c_void) {
    ffi::guard((), || {
        // SAFETY: (a)–(c) null or a valid context, exclusive (C contract).
        if let Some(s) = unsafe { ctx_settings(c) } {
            s.v1.cert_cb = (cb, arg as usize);
        }
    })
}

/// `SSL_CTX_set_tlsext_ticket_key_evp_cb` (see the module docs for the
/// ticket format). Always 1.
///
/// # Safety
///
/// `c`: null or a valid context with no concurrent use.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_set_tlsext_ticket_key_evp_cb")]
pub unsafe extern "C" fn SSL_CTX_set_tlsext_ticket_key_evp_cb(
    c: *mut SslCtx,
    cb: Option<TicketKeyEvpCb>,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) null or a valid context, exclusive (C contract).
        if let Some(c) = unsafe { ctx_mut(c) } {
            c.v1.ticket_key_cb = cb.map(TicketKeyCb::Evp);
        }
        1
    })
}

/// `SSL_CTX_set_timeout`: previous timeout (0 for a null context).
///
/// # Safety
///
/// `c`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_set_timeout")]
pub unsafe extern "C" fn SSL_CTX_set_timeout(c: *mut SslCtx, t: c_long) -> c_long {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) null or a valid context, read only (atomic).
        unsafe { ctx_ref(c) }.map_or(0, |c| c.v1.timeout.swap(t, Ordering::Relaxed))
    })
}

/// `SSL_CTX_get_timeout`.
///
/// # Safety
///
/// `c`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_get_timeout")]
pub unsafe extern "C" fn SSL_CTX_get_timeout(c: *const SslCtx) -> c_long {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) null or a valid context, read only.
        unsafe { ctx_ref(c) }.map_or(0, |c| c.v1.timeout())
    })
}

/// `SSL_CTX_get_verify_callback`.
///
/// # Safety
///
/// `c`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_get_verify_callback")]
pub unsafe extern "C" fn SSL_CTX_get_verify_callback(
    c: *const SslCtx,
) -> crate::x509_vfy::VerifyCb {
    ffi::guard(None, || {
        // SAFETY: (a)–(c) null or a valid context, read only.
        unsafe { ctx_ref(c) }.and_then(|c| c.s.verify_cb)
    })
}

/// `SSL_CTX_get_verify_depth` (-1: not set).
///
/// # Safety
///
/// `c`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_get_verify_depth")]
pub unsafe extern "C" fn SSL_CTX_get_verify_depth(c: *const SslCtx) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) null or a valid context, read only.
        unsafe { ctx_ref(c) }.map_or(0, |c| c.s.verify_depth)
    })
}

/// `SSL_CTX_get_security_level`.
///
/// # Safety
///
/// `c`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_get_security_level")]
pub unsafe extern "C" fn SSL_CTX_get_security_level(c: *const SslCtx) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) null or a valid context, read only.
        unsafe { ctx_ref(c) }.map_or(0, |c| c.s.v1.security_level)
    })
}

/// `SSL_CTX_get0_certificate`: certificate of the context (borrowed).
///
/// # Safety
///
/// `c`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_get0_certificate")]
pub unsafe extern "C" fn SSL_CTX_get0_certificate(c: *const SslCtx) -> *mut X509 {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) null or a valid context, read only.
        unsafe { ctx_ref(c) }.map_or(core::ptr::null_mut(), |c| c.s.cert)
    })
}

/// `SSL_CTX_get0_param`: verification parameters of the context, copied
/// into each new connection (`SSL_get0_param`) and applied when the peer
/// is verified.
///
/// # Safety
///
/// `c`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_get0_param")]
pub unsafe extern "C" fn SSL_CTX_get0_param(c: *mut SslCtx) -> *mut Param {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) null or a valid context, read only.
        unsafe { ctx_ref(c) }.map_or(core::ptr::null_mut(), |c| c.v1.param)
    })
}

/// `SSL_CTX_add_client_CA`: adds the subject of `x` to the client CA list
/// sent in the `CertificateRequest`.
///
/// # Safety
///
/// `c`: null or a valid context with no concurrent use; `x`: null or a
/// valid certificate.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_add_client_CA")]
pub unsafe extern "C" fn SSL_CTX_add_client_CA(c: *mut SslCtx, x: *mut X509) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) null or a valid context, exclusive (C contract).
        let Some(c) = (unsafe { ctx_mut(c) }) else {
            return 0;
        };
        if x.is_null() {
            return 0;
        }
        if c.client_ca.is_null() {
            c.client_ca = crate::stack::new_stack();
        }
        // SAFETY: (a)–(c) the list is owned by the context; `x` valid.
        unsafe { add_subject(c.client_ca, x) }
    })
}

/// Pushes a copy of the subject of `x` onto the names stack `st`.
///
/// # Safety
///
/// `st`: valid owned `STACK_OF(X509_NAME)`; `x`: valid certificate.
pub(crate) unsafe fn add_subject(st: *mut crate::stack::Stack, x: *mut X509) -> c_int {
    // SAFETY: (a)–(c) valid certificate (contract), read only.
    let name = unsafe { crate::x509::X509_get_subject_name(x) };
    // SAFETY: name valid while `x` lives; the copy is owned by the stack.
    let copy = unsafe { crate::x509::X509_NAME_dup(name) };
    if copy.is_null() {
        return 0;
    }
    // SAFETY: (a)–(c) valid stack (contract), `copy` handed over.
    c_int::from(unsafe { crate::stack::OPENSSL_sk_push(st, copy.cast()) } > 0)
}
