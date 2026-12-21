//! `SSL_SESSION` properties used by servers and their session caches
//! (nginx, Apache `mod_ssl`, lighttpd) and by Python: identifier, dates,
//! `sid_ctx`, ticket application data; server-side sessions (state kept
//! by the server cache, `session_cache.rs`).
//!
//! A server session carries the `tls-proto` server state
//! ([`ServerSession`]): it can be serialised (`i2d_SSL_SESSION`, private
//! field `[30]` of the `ticket::der` format) for a cache shared between
//! processes and handed back by the `SSL_CTX_sess_set_get_cb` callback.
//! Its date and timeout (`SSL_SESSION_set_time`, `SSL_SESSION_set_timeout`)
//! apply to the resumption.
//!
//! Compression does not exist (decisions.md §1.28):
//! `SSL_SESSION_get_compress_id` is always 0.

use super::raise_ssl;
use super::session::{SslSession, new_session, session};
use crate::ffi;
use core::ffi::{c_int, c_long, c_uchar, c_uint, c_void};
use crypto_core::secret::SecretBytes;
use std::sync::{Mutex, MutexGuard, PoisonError};
use tls_proto::ticket::{ServerSession, StoredSession};

/// `SSL_R_SSL_SESSION_ID_CONTEXT_TOO_LONG`.
pub(crate) const SID_CTX_TOO_LONG: c_int = 273;
/// `SSL_MAX_SID_CTX_LENGTH`.
pub(crate) const MAX_SID_CTX: usize = 32;

/// Mutable properties of a session.
#[derive(Default)]
struct Parts {
    /// Identifier (`SSL_SESSION_get_id`).
    id: Vec<u8>,
    /// Application context (`SSL_SESSION_set1_id_context`).
    sid_ctx: Vec<u8>,
    /// Creation date (s since the epoch).
    created: i64,
    /// Date set by `SSL_SESSION_set_time`.
    time: Option<i64>,
    /// Timeout set by `SSL_SESSION_set_timeout`.
    timeout: Option<i64>,
    /// `SSL_SESSION_set1_ticket_appdata`.
    appdata: Vec<u8>,
    /// Server state (server sessions only).
    server: Option<ServerSession>,
}

/// Extension of `SSL_SESSION` (per-session lock: a session may be shared
/// between threads).
#[derive(Default)]
pub(crate) struct SessionV1(Mutex<Parts>);

/// Current date (s since the epoch).
pub(crate) fn now() -> i64 {
    i64::try_from(tls_proto::ticket::system_clock() / 1000).unwrap_or(0)
}

impl SessionV1 {
    /// Properties of a new session (client: identifier derived from the
    /// ticket, as OpenSSL does).
    pub(crate) fn new(inner: Option<&StoredSession>) -> Self {
        Self(Mutex::new(Parts {
            id: inner.map(StoredSession::id).unwrap_or_default(),
            created: now(),
            ..Parts::default()
        }))
    }

    /// Lock (poisoned: recovered, the state stays consistent).
    fn lock(&self) -> MutexGuard<'_, Parts> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Server session?
    pub(crate) fn is_server(&self) -> bool {
        self.lock().server.is_some()
    }

    /// `sid_ctx`.
    pub(crate) fn sid_ctx(&self) -> Vec<u8> {
        self.lock().sid_ctx.clone()
    }

    /// Identifier.
    pub(crate) fn id(&self) -> Vec<u8> {
        self.lock().id.clone()
    }

    /// DER of a server session (`None`: client session).
    pub(crate) fn server_der(&self) -> Option<Result<SecretBytes, tls_proto::Error>> {
        let p = self.lock();
        let st = p.server.as_ref()?;
        Some(st.to_der(&p.id, &p.sid_ctx))
    }

    /// Server state for a resumption, with the date and timeout set by the
    /// application; `None` if expired or not a server session.
    pub(crate) fn resume_state(&self) -> Option<SecretBytes> {
        let p = self.lock();
        let st = p.server.as_ref()?;
        let time = p
            .time
            .unwrap_or_else(|| i64::try_from(st.issued_ms() / 1000).unwrap_or(0));
        let timeout = p.timeout.unwrap_or_else(|| i64::from(st.lifetime()));
        if time.saturating_add(timeout) < now() {
            return None;
        }
        let mut copy = ServerSession::decode(st.encode().ok()?.expose_secret())?;
        if p.time.is_some() || p.timeout.is_some() {
            // Date in ms, lifetime within the ticket bounds (7 days).
            copy.set_issued_ms(u64::try_from(time).unwrap_or(0).saturating_mul(1000));
            copy.set_lifetime(u32::try_from(timeout.clamp(1, 604_800)).unwrap_or(1));
        }
        copy.encode().ok()
    }

    /// Date (s).
    pub(crate) fn time(&self, inner: Option<&StoredSession>) -> i64 {
        let p = self.lock();
        if let Some(t) = p.time {
            return t;
        }
        if let Some(st) = &p.server {
            return i64::try_from(st.issued_ms() / 1000).unwrap_or(0);
        }
        inner.map_or(p.created, |i| {
            i64::try_from(i.received_ms() / 1000).unwrap_or(0)
        })
    }

    /// Timeout (s).
    pub(crate) fn timeout(&self, inner: Option<&StoredSession>) -> i64 {
        let p = self.lock();
        if let Some(t) = p.timeout {
            return t;
        }
        if let Some(st) = &p.server {
            return i64::from(st.lifetime());
        }
        inner.map_or(0, |i| i64::from(i.lifetime()))
    }

    /// Expired at the current date (server cache)?
    pub(crate) fn expired(&self) -> bool {
        let p = self.lock();
        let Some(st) = &p.server else {
            return false;
        };
        let time = p
            .time
            .unwrap_or_else(|| i64::try_from(st.issued_ms() / 1000).unwrap_or(0));
        let timeout = p.timeout.unwrap_or_else(|| i64::from(st.lifetime()));
        time.saturating_add(timeout) < now()
    }
}

/// New server session (one reference) for the state `state`.
pub(crate) fn new_server_session(
    state: ServerSession,
    id: &[u8],
    sid_ctx: &[u8],
    verify_result: c_long,
) -> *mut SslSession {
    let p = new_session(None, Some(state.cipher_suite()), verify_result);
    // SAFETY: (a)–(c) fresh session, not yet shared.
    if let Some(r) = unsafe { session(p) } {
        let mut parts = r.v1.lock();
        parts.id = id.to_vec();
        parts.sid_ctx = sid_ctx.to_vec();
        parts.server = Some(state);
    }
    p
}

/// New server session decoded from its DER (`d2i_SSL_SESSION`), `None` if
/// `der` is not a server session.
pub(crate) fn server_session_from_der(der: &[u8]) -> Option<*mut SslSession> {
    let (state, id, ctx) = ServerSession::from_der(der).ok()?;
    Some(new_server_session(state, &id, &ctx, 0))
}

/// `SSL_SESSION_get_id`: identifier (and its length in `len`).
///
/// # Safety
///
/// `s`: null or a valid session; `len`: null or writable.
#[unsafe(export_name = "opentls_libssl_SSL_SESSION_get_id")]
pub unsafe extern "C" fn SSL_SESSION_get_id(s: *const SslSession, len: *mut c_uint) -> *const u8 {
    ffi::guard(core::ptr::null(), || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(r) = (unsafe { session(s) }) else {
            // SAFETY: (a)–(c) `len`: null tested by `ffi::set`, writable.
            unsafe { ffi::set(len, 0) };
            return core::ptr::null();
        };
        let p = r.v1.lock();
        // SAFETY: (a)–(c) `len`: null tested by `ffi::set`, writable.
        unsafe { ffi::set(len, c_uint::try_from(p.id.len()).unwrap_or(0)) };
        // The buffer lives as long as the session and its identifier (as
        // OpenSSL's `session_id` field).
        p.id.as_ptr()
    })
}

/// `SSL_SESSION_set1_id_context` (at most 32 bytes).
///
/// # Safety
///
/// `s`: null or a valid session; `ctx` readable for `len` bytes.
#[unsafe(export_name = "opentls_libssl_SSL_SESSION_set1_id_context")]
pub unsafe extern "C" fn SSL_SESSION_set1_id_context(
    s: *mut SslSession,
    ctx: *const c_uchar,
    len: c_uint,
) -> c_int {
    ffi::guard(0, || {
        let n = len as usize;
        if n > MAX_SID_CTX {
            raise_ssl(SID_CTX_TOO_LONG, c"SSL_SESSION_set1_id_context", None);
            return 0;
        }
        // SAFETY: (a)–(c) `ctx` readable for `n` bytes (C contract), read
        // only; null refused with a non-zero length.
        let Some(v) = (unsafe { ffi::bytes(ctx, n) }) else {
            return 0;
        };
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow (interior lock).
        unsafe { session(s) }.map_or(0, |r| {
            r.v1.lock().sid_ctx = v.to_vec();
            1
        })
    })
}

/// `SSL_SESSION_get_time_ex` (seconds since the epoch).
///
/// # Safety
///
/// `s`: null or a valid session.
#[unsafe(export_name = "opentls_libssl_SSL_SESSION_get_time_ex")]
pub unsafe extern "C" fn SSL_SESSION_get_time_ex(s: *const SslSession) -> i64 {
    ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { session(s) }.map_or(0, |r| r.v1.time(r.inner.as_ref()))
    })
}

/// `SSL_SESSION_set_time`: returns `t` (0 for a null session).
///
/// # Safety
///
/// `s`: null or a valid session.
#[unsafe(export_name = "opentls_libssl_SSL_SESSION_set_time")]
pub unsafe extern "C" fn SSL_SESSION_set_time(s: *mut SslSession, t: c_long) -> c_long {
    ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow (interior lock).
        unsafe { session(s) }.map_or(0, |r| {
            r.v1.lock().time = Some(t);
            t
        })
    })
}

/// `SSL_SESSION_set_timeout`: 1 (0 for a null session).
///
/// # Safety
///
/// `s`: null or a valid session.
#[unsafe(export_name = "opentls_libssl_SSL_SESSION_set_timeout")]
pub unsafe extern "C" fn SSL_SESSION_set_timeout(s: *mut SslSession, t: c_long) -> c_long {
    ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow (interior lock).
        unsafe { session(s) }.map_or(0, |r| {
            r.v1.lock().timeout = Some(t);
            1
        })
    })
}

/// `SSL_SESSION_set1_ticket_appdata` (copy; `data` null: empty).
///
/// # Safety
///
/// `ss`: null or a valid session; `data` readable for `len` bytes.
#[unsafe(export_name = "opentls_libssl_SSL_SESSION_set1_ticket_appdata")]
pub unsafe extern "C" fn SSL_SESSION_set1_ticket_appdata(
    ss: *mut SslSession,
    data: *const c_void,
    len: usize,
) -> c_int {
    ffi::guard(0, || {
        let v = if data.is_null() {
            Vec::new()
        } else {
            // SAFETY: (a)–(c) `data` readable for `len` bytes (C contract),
            // read only.
            match unsafe { ffi::bytes(data.cast(), len) } {
                Some(v) => v.to_vec(),
                None => return 0,
            }
        };
        // SAFETY: (a) `ss`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow (interior lock).
        unsafe { session(ss) }.map_or(0, |r| {
            r.v1.lock().appdata = v;
            1
        })
    })
}

/// `SSL_SESSION_get0_ticket_appdata`: borrowed pointer and length (null and
/// 0 if none).
///
/// # Safety
///
/// `ss`: null or a valid session; `data`, `len`: null or writable.
#[unsafe(export_name = "opentls_libssl_SSL_SESSION_get0_ticket_appdata")]
pub unsafe extern "C" fn SSL_SESSION_get0_ticket_appdata(
    ss: *mut SslSession,
    data: *mut *mut c_void,
    len: *mut usize,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `ss`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow (interior lock).
        let Some(r) = (unsafe { session(ss) }) else {
            return 0;
        };
        let p = r.v1.lock();
        let ptr: *mut c_void = if p.appdata.is_empty() {
            core::ptr::null_mut()
        } else {
            p.appdata.as_ptr().cast_mut().cast()
        };
        // SAFETY: (a)–(c) `data`, `len`: null tested by `ffi::set`, writable
        // (C contract).
        unsafe { ffi::set(data, ptr) };
        // SAFETY: same.
        unsafe { ffi::set(len, p.appdata.len()) };
        1
    })
}

/// `SSL_SESSION_get_compress_id`: always 0 (no compression, decisions.md
/// §1.28).
#[unsafe(export_name = "opentls_libssl_SSL_SESSION_get_compress_id")]
pub extern "C" fn SSL_SESSION_get_compress_id(_s: *const SslSession) -> c_uint {
    ffi::guard(0, || 0)
}

/// Copies `sid_ctx` checked for length, or records OpenSSL's error.
///
/// # Safety
///
/// `ctx`: null or readable for `len` bytes.
pub(crate) unsafe fn checked_sid_ctx(
    ctx: *const c_uchar,
    len: c_uint,
    func: &core::ffi::CStr,
) -> Option<Vec<u8>> {
    let n = len as usize;
    if n > MAX_SID_CTX {
        raise_ssl(SID_CTX_TOO_LONG, func, None);
        return None;
    }
    // SAFETY: (a)–(c) `ctx` readable for `n` bytes (caller's C contract),
    // read only; null refused with a non-zero length.
    unsafe { ffi::bytes(ctx, n) }.map(<[u8]>::to_vec)
}
