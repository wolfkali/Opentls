//! TLS 1.3 external PSKs through the C ABI (RFC 8446 §4.2.11, decisions.md
//! §1.22): `SSL_CTX_set_psk_use_session_callback` (client) and
//! `SSL_CTX_set_psk_find_session_callback` (server) callbacks, which
//! exchange an `SSL_SESSION` built by the application (`SSL_SESSION_new`,
//! `SSL_SESSION_set1_master_key`, `SSL_SESSION_set_cipher`), and the legacy
//! `SSL_CTX_set_psk_client_callback` / `SSL_CTX_set_psk_server_callback`
//! callbacks (raw identity and key, SHA-256 like OpenSSL in TLS 1.3).
//!
//! Built on `tls-proto`'s external PSKs: `psk_dhe_ke` mode only (an
//! ephemeral key exchange always accompanies the PSK, forward secrecy),
//! 16- to 256-byte key, neither TLS 1.2 nor 0-RTT. A server whose PSK is
//! selected sends neither a certificate nor a `CertificateRequest`; a server
//! with only PSK callbacks (no certificate) fails if the client offers no
//! PSK.
//!
//! Boundary security: the session returned by a callback belongs to the
//! library (freed after reading, like OpenSSL); the client callback's
//! identity is copied immediately, bounded to 1024 bytes; the legacy
//! callback's key goes through a wiped buffer; a returned length beyond the
//! buffer is rejected without reading; an out-of-policy PSK (key too short,
//! TLS 1.2 suite) is rejected with an explicit text, never silently ignored
//! on the client.
//!
//! Intentional differences: the client callback is called only once (null
//! `md`); after a `HelloRetryRequest` with another hash function, the PSK is
//! dropped without a new call. A server callback returning 0 means unknown
//! identity (OpenSSL: fatal error): the certificate takes over if there is
//! one. `SSL_get_psk_identity_hint` returns `NULL` (no hint in TLS 1.3); a
//! hint that is set is checked then ignored.

use super::{Conn, Inner, Ssl, outer, ssl_ref, ssl_settings};
use crate::ffi;
use crate::ssl::ctx::{
    PskClientCb, PskFindSessionCb, PskServerCb, PskUseSessionCb, SslCtx, ctx_settings,
};
use crate::ssl::session::{SSL_SESSION_free, SslSession, session};
use crate::ssl::{raise_ssl, reason};
use core::ffi::{CStr, c_char, c_int, c_uint};
use crypto_core::digest::DigestAlgorithm;
use crypto_core::secret::SecretBytes;
use std::ffi::CString;
use std::sync::Arc;
use tls_proto::psk::{ExternalPsk, MAX_IDENTITY_LEN, PskStore};

/// `PSK_MAX_IDENTITY_LEN` (legacy interface).
const PSK_MAX_IDENTITY_LEN: usize = 256;
/// `PSK_MAX_PSK_LEN` (legacy interface).
const PSK_MAX_PSK_LEN: usize = 512;
/// Longest TLS 1.2 identity hint (`PSK_MAX_IDENTITY_LEN / 2`... OpenSSL:
/// 128 bytes).
const MAX_HINT_LEN: usize = 128;

/// Reason set on a PSK rejection.
#[track_caller]
fn bad_psk(func: &CStr, why: &str) {
    raise_ssl(reason::BAD_PSK, func, Some(&format!("OpenTLS: {why}")));
}

/// Reads then frees the session returned by a callback (ownership
/// transferred to the library, like OpenSSL).
///
/// # Safety
///
/// `sess`: null or a valid session whose reference the caller hands over.
unsafe fn take_session(
    sess: *mut SslSession,
    identity: &[u8],
) -> Option<Result<ExternalPsk, &'static str>> {
    // SAFETY: (a) `sess`: null (gives `None`) or a live object handed out by
    // this library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    let r = unsafe { session(sess) }.map(|s| s.external_psk(identity));
    // SAFETY: reference handed over by the callback (null accepted).
    unsafe { SSL_SESSION_free(sess) };
    r
}

impl Inner {
    /// Client: external PSK to offer, from the application callbacks
    /// (`Ok(None)` with no callback or PSK). `Err` after a recorded error: a
    /// PSK supplied but out of policy makes the connection fail.
    pub(super) fn client_psk(&mut self) -> Result<Option<ExternalPsk>, ()> {
        let func = c"tls_construct_ctos_psk";
        let cbs = self.s.psk;
        let ssl = self.owner.cast_mut();
        if let Some(cb) = cbs.use_session {
            let mut id: *const u8 = core::ptr::null();
            let mut idlen = 0usize;
            let mut sess: *mut SslSession = core::ptr::null_mut();
            // SAFETY: application callback; writable local outputs; `md` null
            // on the first `ClientHello`.
            let ok = unsafe {
                cb(
                    ssl,
                    core::ptr::null(),
                    &raw mut id,
                    &raw mut idlen,
                    &raw mut sess,
                )
            };
            if ok == 0 {
                // SAFETY: session possibly handed over.
                unsafe { SSL_SESSION_free(sess) };
                raise_ssl(reason::BAD_PSK, func, None);
                return Err(());
            }
            if !sess.is_null() {
                if idlen > MAX_IDENTITY_LEN {
                    // SAFETY: session handed over.
                    unsafe { SSL_SESSION_free(sess) };
                    bad_psk(func, "PSK identity longer than 1024 bytes");
                    return Err(());
                }
                // SAFETY: identity readable for `idlen` bytes during the call
                // (callback contract), copied immediately.
                let Some(identity) = (unsafe { ffi::bytes(id, idlen) }).map(<[u8]>::to_vec) else {
                    // SAFETY: session handed over.
                    unsafe { SSL_SESSION_free(sess) };
                    bad_psk(func, "PSK identity missing");
                    return Err(());
                };
                // SAFETY: session handed over by the callback.
                return match unsafe { take_session(sess, &identity) } {
                    Some(Ok(p)) => Ok(Some(p)),
                    Some(Err(why)) => {
                        bad_psk(func, why);
                        Err(())
                    }
                    None => Ok(None),
                };
            }
        }
        let Some(cb) = cbs.client else {
            return Ok(None);
        };
        let mut identity = [0u8; PSK_MAX_IDENTITY_LEN + 1];
        let mut key = SecretBytes::zeroed(PSK_MAX_PSK_LEN);
        let max_id = c_uint::try_from(PSK_MAX_IDENTITY_LEN).unwrap_or(0);
        let max_key = c_uint::try_from(PSK_MAX_PSK_LEN).unwrap_or(0);
        // SAFETY: application callback; local buffers writable for the
        // announced lengths (identity: one extra byte for the final NUL); no
        // hint in TLS 1.3.
        let n = unsafe {
            cb(
                ssl,
                core::ptr::null(),
                identity.as_mut_ptr().cast::<c_char>(),
                max_id,
                key.expose_secret_mut().as_mut_ptr(),
                max_key,
            )
        };
        let n = usize::try_from(n).unwrap_or(usize::MAX);
        if n == 0 {
            return Ok(None);
        }
        if n > PSK_MAX_PSK_LEN {
            raise_ssl(reason::BAD_PSK, func, None);
            return Err(());
        }
        // Identity: C string in the buffer (final NUL forced).
        if let Some(last) = identity.last_mut() {
            *last = 0;
        }
        let idlen = identity.iter().position(|&b| b == 0).unwrap_or(0);
        let psk = ExternalPsk::new(
            identity.get(..idlen).unwrap_or_default(),
            key.expose_secret().get(..n).unwrap_or_default(),
            DigestAlgorithm::Sha256,
        );
        match psk {
            Ok(p) => Ok(Some(p)),
            Err(tls_proto::Error::InvalidConfig(why)) => {
                bad_psk(func, why);
                Err(())
            }
            Err(_) => {
                raise_ssl(reason::BAD_PSK, func, None);
                Err(())
            }
        }
    }

    /// Server: PSK store wired to the application callbacks.
    pub(super) fn psk_store(&self) -> Option<Arc<dyn PskStore>> {
        let cbs = self.s.psk;
        cbs.server_side().then(|| {
            Arc::new(CbStore {
                ssl: self.owner as usize,
                find: cbs.find_session,
                legacy: cbs.server,
                last: std::sync::Mutex::new(None),
            }) as Arc<dyn PskStore>
        })
    }
}

/// Server PSK store: application callbacks, called while processing the
/// `ClientHello` (the received `SSL *` gives access to the shared state:
/// application data, server name).
struct CbStore {
    /// `SSL *` (address; the connection lives during its handshake).
    ssl: usize,
    /// `SSL_CTX_set_psk_find_session_callback`.
    find: PskFindSessionCb,
    /// `SSL_CTX_set_psk_server_callback`.
    legacy: PskServerCb,
    /// Last identity looked up and its result: `tls-proto` queries the store
    /// to choose the suite then to accept the PSK; the application callbacks
    /// are called only once per identity.
    last: std::sync::Mutex<Option<(Vec<u8>, Option<ExternalPsk>)>>,
}

impl PskStore for CbStore {
    fn find(&self, identity: &[u8]) -> Option<ExternalPsk> {
        let mut last = self
            .last
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((id, p)) = last.as_ref()
            && id.as_slice() == identity
        {
            return p.clone();
        }
        let p = self.lookup(identity);
        *last = Some((identity.to_vec(), p.clone()));
        p
    }
}

impl CbStore {
    /// Queries the application callbacks.
    fn lookup(&self, identity: &[u8]) -> Option<ExternalPsk> {
        let func = c"tls_parse_ctos_psk";
        let ssl = self.ssl as *mut Ssl;
        if let Some(cb) = self.find {
            let mut sess: *mut SslSession = core::ptr::null_mut();
            // SAFETY: application callback; identity readable over its
            // length during the call; writable local output.
            let ok = unsafe { cb(ssl, identity.as_ptr(), identity.len(), &raw mut sess) };
            if ok == 0 {
                // SAFETY: session possibly handed over.
                unsafe { SSL_SESSION_free(sess) };
                return None;
            }
            // SAFETY: session handed over by the callback.
            match unsafe { take_session(sess, identity) } {
                Some(Ok(p)) => return Some(p),
                Some(Err(why)) => {
                    bad_psk(func, why);
                    return None;
                }
                None => {}
            }
        }
        let cb = self.legacy?;
        // Legacy interface: identity as a C string, without interior NUL.
        if identity.len() > PSK_MAX_IDENTITY_LEN {
            return None;
        }
        let id = CString::new(identity).ok()?;
        let mut key = SecretBytes::zeroed(PSK_MAX_PSK_LEN);
        let max_key = c_uint::try_from(PSK_MAX_PSK_LEN).unwrap_or(0);
        // SAFETY: application callback; NUL-terminated string; local
        // buffer writable for `max_key` bytes.
        let n = unsafe {
            cb(
                ssl,
                id.as_ptr(),
                key.expose_secret_mut().as_mut_ptr(),
                max_key,
            )
        };
        let n = usize::try_from(n).unwrap_or(usize::MAX);
        if n == 0 || n > PSK_MAX_PSK_LEN {
            return None;
        }
        let k = key.expose_secret().get(..n).unwrap_or_default();
        match ExternalPsk::new(identity, k, DigestAlgorithm::Sha256) {
            Ok(p) => Some(p),
            Err(tls_proto::Error::InvalidConfig(why)) => {
                bad_psk(func, why);
                None
            }
            Err(_) => None,
        }
    }
}

/// Defines `SSL_CTX_set_*` and `SSL_set_*` for a PSK callback.
macro_rules! psk_cb_api {
    ($ctx_fn:ident, $ssl_fn:ident, $t:ty, $field:ident) => {
        #[doc = concat!("`", stringify!($ctx_fn), "`.")]
        ///
        /// # Safety
        ///
        /// `c`: null or a valid context; callback valid while it is set.
        #[unsafe(export_name = concat!("opentls_libssl_", stringify!($ctx_fn)))]
        pub unsafe extern "C" fn $ctx_fn(c: *mut SslCtx, cb: $t) {
            ffi::guard((), || {
                // SAFETY: (a) `c`: null (gives `None`) or a live object handed
                // out by this library (C contract), aligned by its `Box`; (b)
                // valid for the whole object; (c) exclusive borrow for the call
                // (the C API forbids concurrent use of one object).
                if let Some(s) = unsafe { ctx_settings(c) } {
                    s.psk.$field = cb;
                }
            });
        }

        #[doc = concat!("`", stringify!($ssl_fn), "`.")]
        ///
        /// # Safety
        ///
        /// `s`: null or a valid connection; callback valid while it is set.
        #[unsafe(export_name = concat!("opentls_libssl_", stringify!($ssl_fn)))]
        pub unsafe extern "C" fn $ssl_fn(s: *mut Ssl, cb: $t) {
            ffi::guard((), || {
                // SAFETY: (a) `s`: null (gives `None`) or a live object handed
                // out by this library (C contract), aligned by its `Box`; (b)
                // valid for the whole object; (c) exclusive borrow for the call
                // (the C API forbids concurrent use of one object).
                if let Some(mut x) = unsafe { ssl_settings(s) } {
                    x.psk.$field = cb;
                }
            });
        }
    };
}

psk_cb_api!(
    SSL_CTX_set_psk_use_session_callback,
    SSL_set_psk_use_session_callback,
    PskUseSessionCb,
    use_session
);
psk_cb_api!(
    SSL_CTX_set_psk_find_session_callback,
    SSL_set_psk_find_session_callback,
    PskFindSessionCb,
    find_session
);
psk_cb_api!(
    SSL_CTX_set_psk_client_callback,
    SSL_set_psk_client_callback,
    PskClientCb,
    client
);
psk_cb_api!(
    SSL_CTX_set_psk_server_callback,
    SSL_set_psk_server_callback,
    PskServerCb,
    server
);

/// Checks an identity hint (TLS 1.2 only, ignored in TLS 1.3).
///
/// # Safety
///
/// `hint`: null or a C string.
unsafe fn hint_ok(hint: *const c_char, func: &CStr) -> c_int {
    // SAFETY: contract forwarded (bounded string).
    match unsafe { ffi::cstr_bounded(hint, MAX_HINT_LEN + 1) } {
        Some(h) if h.len() > MAX_HINT_LEN => {
            raise_ssl(reason::DATA_LENGTH_TOO_LONG, func, None);
            0
        }
        _ => 1,
    }
}

/// `SSL_CTX_use_psk_identity_hint`: checked, no effect in TLS 1.3.
///
/// # Safety
///
/// `c`: null or a valid context; `hint` null or a C string.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_use_psk_identity_hint")]
pub unsafe extern "C" fn SSL_CTX_use_psk_identity_hint(
    c: *mut SslCtx,
    hint: *const c_char,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if unsafe { ctx_settings(c) }.is_none() {
            return 0;
        }
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `hint_ok`.
        unsafe { hint_ok(hint, c"SSL_CTX_use_psk_identity_hint") }
    })
}

/// `SSL_use_psk_identity_hint`: checked, no effect in TLS 1.3.
///
/// # Safety
///
/// `s`: null or a valid connection; `hint` null or a C string.
#[unsafe(export_name = "opentls_libssl_SSL_use_psk_identity_hint")]
pub unsafe extern "C" fn SSL_use_psk_identity_hint(s: *mut Ssl, hint: *const c_char) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        if unsafe { outer(s) }.is_none() {
            return 0;
        }
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `hint_ok`.
        unsafe { hint_ok(hint, c"SSL_use_psk_identity_hint") }
    })
}

/// `SSL_get_psk_identity_hint`: `NULL` (no hint in TLS 1.3).
#[unsafe(export_name = "opentls_libssl_SSL_get_psk_identity_hint")]
pub extern "C" fn SSL_get_psk_identity_hint(_s: *const Ssl) -> *const c_char {
    crate::ffi::guard(core::ptr::null(), core::ptr::null)
}

/// `SSL_get_psk_identity`: identity of the selected external PSK (`NULL`
/// without an external PSK, or if it contains a NUL byte).
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_get_psk_identity")]
pub unsafe extern "C" fn SSL_get_psk_identity(s: *const Ssl) -> *const c_char {
    ffi::guard(core::ptr::null(), || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(x) = (unsafe { ssl_ref(s) }) else {
            return core::ptr::null();
        };
        let id = x
            .conn
            .as_ref()
            .and_then(|c| match c {
                Conn::Client(c) => c.external_psk_identity(),
                Conn::Server(c) => c.external_psk_identity(),
            })
            .and_then(|i| CString::new(i).ok());
        let mut slot = x.psk_identity.borrow_mut();
        if slot.as_ref() != id.as_ref() {
            *slot = id;
        }
        slot.as_ref().map_or(core::ptr::null(), |c| c.as_ptr())
    })
}
