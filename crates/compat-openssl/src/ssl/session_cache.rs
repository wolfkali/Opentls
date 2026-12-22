//! Server-side sessions: internal cache of the context, application cache
//! callbacks (`SSL_CTX_sess_set_new_cb`, `_get_cb`, `_remove_cb`) and
//! tickets, as nginx, Apache `mod_ssl` and lighttpd use them.
//!
//! Each server connection gets a `ServerTicketer` (session context of the
//! original `SSL_CTX`, as OpenSSL's `session_ctx`), which is both the
//! `tls-proto` ticket encryption and its session store:
//!
//! - TLS 1.3, tickets enabled: stateless tickets (`AeadTicketer` of the
//!   context, or the application ticket key callback, `v1.rs`); each
//!   ticket yields a new `SSL_SESSION` with a random 32-byte identifier
//!   handed to the new-session callback (cached internally only if a
//!   remove callback is set, as OpenSSL);
//! - TLS 1.3 with `SSL_OP_NO_TICKET`: stateful tickets (the ticket is the
//!   identifier), session in the internal cache and the new-session
//!   callback; the resumption looks in the internal cache then calls the
//!   get-session callback;
//! - TLS 1.2: ticket when the client asks for one and tickets are enabled
//!   (no callback: empty identifier, as OpenSSL), otherwise session
//!   identifier (RFC 5246 §7.4.1.2) with the same cache and callbacks.
//!
//! A cached session is resumed only under the same `sid_ctx` and before its
//! timeout. Its date and timeout may be changed by the application.

use super::conn::Ssl;
use super::ctx::{SslCtx, ctx_ref};
use super::session::{SSL_SESSION_free, SSL_SESSION_up_ref, SslSession, session};
use super::session_v1::new_server_session;
use super::v1::TicketKeyCb;
use crate::ffi;
use core::ffi::{c_int, c_uchar, c_void};
use crypto_core::secret::SecretBytes;
use std::sync::Arc;
use tls_proto::Error;
use tls_proto::suites::ProtocolVersion;
use tls_proto::ticket::{AeadTicketer, ServerSession, SessionStore, Ticketer};

/// `SSL_SESS_CACHE_SERVER`.
pub(crate) const CACHE_SERVER: core::ffi::c_long = 2;
/// `SSL_SESS_CACHE_NO_INTERNAL_LOOKUP`.
const NO_INTERNAL_LOOKUP: core::ffi::c_long = 0x100;
/// `SSL_SESS_CACHE_NO_INTERNAL_STORE`.
const NO_INTERNAL_STORE: core::ffi::c_long = 0x200;

/// Adds `sess` to the internal cache of `ctx` (one reference taken), unless
/// `SSL_SESS_CACHE_NO_INTERNAL_STORE`; evicts the oldest session beyond
/// the cache size (remove callback).
///
/// # Safety
///
/// `ctx_ptr` is the address of `ctx`; `sess` a valid session.
pub(crate) unsafe fn add(ctx: &SslCtx, ctx_ptr: *mut SslCtx, sess: *mut SslSession) {
    if ctx.sess_cache_mode & NO_INTERNAL_STORE != 0 {
        return;
    }
    // SAFETY: (a)–(c) valid session (contract), read only.
    let Some(r) = (unsafe { session(sess) }) else {
        return;
    };
    let id = r.v1.id();
    if id.is_empty() {
        return;
    }
    let mut evicted = Vec::new();
    if let Ok(mut c) = ctx.v1.cache.lock() {
        // SAFETY: (a)–(c) valid session: the cache's reference.
        unsafe { SSL_SESSION_up_ref(sess) };
        if let Some(pos) = c.entries.iter().position(|(k, _)| *k == id) {
            let (_, old) = c.entries.remove(pos);
            evicted.push((old, false));
        }
        c.entries.push((id, sess));
        while c.max > 0 && c.entries.len() > c.max {
            let (_, old) = c.entries.remove(0);
            evicted.push((old, true));
        }
    }
    for (old, notify) in evicted {
        // SAFETY: (a)–(c) reference removed from the cache, lock released.
        unsafe { release(ctx, ctx_ptr, old, notify) };
    }
}

/// Frees a session leaving the cache, after the remove callback if
/// `notify`.
///
/// # Safety
///
/// `old`: a reference held by the cache, given up.
unsafe fn release(ctx: &SslCtx, ctx_ptr: *mut SslCtx, old: *mut SslSession, notify: bool) {
    if notify && let Some(cb) = ctx.v1.remove_cb {
        // SAFETY: application callback with the context and the session
        // (still referenced).
        unsafe { cb(ctx_ptr, old) };
    }
    // SAFETY: (a)–(c) reference given up by the caller.
    unsafe { SSL_SESSION_free(old) };
}

/// Empties the internal cache (`all`) or only its expired sessions,
/// calling the remove callback for each.
pub(crate) fn flush(ctx: &SslCtx, ctx_ptr: *mut SslCtx, all: bool) {
    let removed: Vec<*mut SslSession> = match ctx.v1.cache.lock() {
        Ok(mut c) => {
            let (gone, kept): (Vec<_>, Vec<_>) = core::mem::take(&mut c.entries)
                .into_iter()
                .partition(|(_, s)| {
                    // SAFETY: (a)–(c) references held by the cache.
                    all || unsafe { session(*s) }.is_none_or(|r| r.v1.expired())
                });
            c.entries = kept;
            gone.into_iter().map(|(_, s)| s).collect()
        }
        Err(_) => Vec::new(),
    };
    for s in removed {
        // SAFETY: (a)–(c) reference removed from the cache.
        unsafe { release(ctx, ctx_ptr, s, true) };
    }
}

/// Internal cache lookup of session `id`: `Ok(Some)` usable (one reference
/// for the caller), `Ok(None)` absent, `Err(())` present but unusable
/// (expired or other `sid_ctx`): like OpenSSL, no full handshake fallback
/// to the get-session callback then, and the session stays cached until
/// flushed.
fn lookup(ctx: &SslCtx, id: &[u8], sid_ctx: &[u8]) -> Result<Option<*mut SslSession>, ()> {
    if ctx.sess_cache_mode & NO_INTERNAL_LOOKUP != 0 {
        return Ok(None);
    }
    let Ok(c) = ctx.v1.cache.lock() else {
        return Ok(None);
    };
    let Some(s) = c
        .entries
        .iter()
        .find(|(k, _)| k.as_slice() == id)
        .map(|e| e.1)
    else {
        return Ok(None);
    };
    // SAFETY: (a)–(c) reference held by the cache.
    let Some(r) = (unsafe { session(s) }) else {
        return Err(());
    };
    if r.v1.expired() || r.v1.sid_ctx() != sid_ctx {
        return Err(());
    }
    // SAFETY: (a)–(c) valid session: the caller's reference.
    unsafe { SSL_SESSION_up_ref(s) };
    Ok(Some(s))
}

/// `SSL_CTX_remove_session`: removes `s` from the internal cache (remove
/// callback called); 1 if it was there.
///
/// # Safety
///
/// `c`: null or a valid context; `s`: null or a valid session.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_remove_session")]
pub unsafe extern "C" fn SSL_CTX_remove_session(c: *mut SslCtx, s: *mut SslSession) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) null or a valid context, shared access (cache
        // under its lock).
        let (Some(ctx), Some(r)) = (unsafe { ctx_ref(c) }, unsafe { session(s) }) else {
            return 0;
        };
        // Like OpenSSL: the session is no longer resumable.
        r.not_resumable
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let id = r.v1.id();
        let removed = ctx.v1.cache.lock().ok().and_then(|mut cache| {
            let pos = cache
                .entries
                .iter()
                .position(|(k, p)| *k == id && core::ptr::eq(*p, s))?;
            Some(cache.entries.remove(pos).1)
        });
        // Like OpenSSL: the remove callback sees any session with an
        // identifier, cached or not.
        if !id.is_empty()
            && let Some(cb) = ctx.v1.remove_cb
        {
            // SAFETY: application callback with the context and a valid
            // session (contract).
            unsafe { cb(c, s) };
        }
        match removed {
            Some(old) => {
                // SAFETY: (a)–(c) reference removed from the cache.
                unsafe { release(ctx, c, old, false) };
                1
            }
            None => 0,
        }
    })
}

/// Server session handling of one connection (see the module docs).
pub(crate) struct ServerTicketer {
    /// `SSL *` (address).
    pub(crate) ssl: usize,
    /// Session context (original `SSL_CTX`, address).
    pub(crate) ctx: usize,
    /// TLS 1.3 stateful tickets (`SSL_OP_NO_TICKET`).
    pub(crate) stateful: bool,
    /// Ticket lifetime (s).
    pub(crate) lifetime: u32,
    /// Context ticket keys (stateless tickets without a key callback),
    /// rotated automatically by `tls-proto` (`SSL_CTX_new`).
    pub(crate) default: Option<Arc<AeadTicketer>>,
    /// Verification result recorded in the sessions.
    pub(crate) verify_result: core::ffi::c_long,
    /// The application ticket key callback asked for a renewal (2) when
    /// decrypting.
    pub(crate) renew: std::sync::atomic::AtomicBool,
}

impl ServerTicketer {
    /// Session context.
    fn ctx(&self) -> Option<&SslCtx> {
        // SAFETY: (a)–(c) the original context is referenced by the
        // connection, which owns the configuration holding this object.
        unsafe { ctx_ref(self.ctx as *const SslCtx) }
    }

    /// `sid_ctx` of the connection now.
    fn sid_ctx(&self) -> Vec<u8> {
        super::conn::v1_sid_ctx(self.ssl as *const Ssl)
    }

    /// New session `id` for `plain`: adopted by the connection, cached
    /// (`cache`), handed to the new-session callback (non-empty identifier).
    fn created(&self, plain: &[u8], id: &[u8], cache: bool) -> Result<(), Error> {
        let state = ServerSession::decode(plain).ok_or(Error::internal("session state"))?;
        let sess = new_server_session(state, id, &self.sid_ctx(), self.verify_result);
        let ssl = self.ssl as *mut Ssl;
        let ctx_ptr = self.ctx as *mut SslCtx;
        if let Some(ctx) = self.ctx().filter(|c| c.sess_cache_mode & CACHE_SERVER != 0)
            && !id.is_empty()
        {
            if cache || ctx.v1.remove_cb.is_some() {
                // SAFETY: valid fresh session; `ctx_ptr` is `ctx`.
                unsafe { add(ctx, ctx_ptr, sess) };
            }
            if let Some(cb) = ctx.v1.new_cb {
                // The callback receives a reference it keeps if it returns 1.
                // SAFETY: (a)–(c) valid session.
                unsafe { SSL_SESSION_up_ref(sess) };
                // SAFETY: application callback with the connection and the
                // session (`SSL_CTX_sess_set_new_cb` contract).
                if unsafe { cb(ssl, sess) } == 0 {
                    // SAFETY: (a)–(c) reference not kept by the callback.
                    unsafe { SSL_SESSION_free(sess) };
                }
            }
        }
        // The connection's session (reference handed over).
        super::conn::v1_adopt_session(ssl, sess);
        Ok(())
    }

    /// Session `id` from the internal cache or the get-session callback:
    /// its state for the resumption (the session becomes the connection's).
    fn find_session(&self, id: &[u8]) -> Option<SecretBytes> {
        let ctx = self.ctx()?;
        let ctx_ptr = self.ctx as *mut SslCtx;
        let sid_ctx = self.sid_ctx();
        let found = lookup(ctx, id, &sid_ctx).ok()?.or_else(|| {
            let cb = ctx.v1.get_cb?;
            let len = c_int::try_from(id.len()).ok()?;
            let mut copy: c_int = 1;
            // SAFETY: application callback; `id` readable for `len` bytes,
            // `copy` writable (`SSL_CTX_sess_set_get_cb` contract).
            let s = unsafe { cb(self.ssl as *mut Ssl, id.as_ptr(), len, &raw mut copy) };
            if s.is_null() {
                return None;
            }
            if copy != 0 {
                // SAFETY: (a)–(c) valid session returned by the callback.
                unsafe { SSL_SESSION_up_ref(s) };
            }
            // Like OpenSSL: added to the internal cache.
            // SAFETY: valid session; `ctx_ptr` is `ctx`.
            unsafe { add(ctx, ctx_ptr, s) };
            Some(s)
        })?;
        // SAFETY: (a)–(c) our reference.
        let state = unsafe { session(found) }.and_then(|r| {
            (r.v1.sid_ctx() == sid_ctx && r.resumable())
                .then(|| r.v1.resume_state())
                .flatten()
        });
        match state {
            Some(st) => {
                super::conn::v1_adopt_session(self.ssl as *mut Ssl, found);
                Some(st)
            }
            None => {
                // SAFETY: (a)–(c) our reference, given up.
                unsafe { SSL_SESSION_free(found) };
                None
            }
        }
    }

    /// Application ticket key callback, encryption (`enc` = 1) or
    /// decryption: key derived from the application's keys, `None` if the
    /// callback refuses (`Some(Err)`: fatal error), with its result.
    fn app_key(
        &self,
        cb: TicketKeyCb,
        name: &mut [u8; 16],
        iv: &mut [u8; 16],
        enc: bool,
    ) -> Option<Result<(AeadTicketer, c_int), Error>> {
        let cctx = crate::cipher::ticket_key_capture_ctx();
        let ssl = self.ssl as *mut Ssl;
        let e = c_int::from(enc);
        let mut mac_buf = SecretBytes::zeroed(64);
        let mac = mac_buf.expose_secret_mut();
        let mut mac_len = 0usize;
        let r = match cb {
            TicketKeyCb::Evp(f) => {
                let hmac = c"HMAC";
                // SAFETY: (a)–(c) static name, fresh objects.
                let m = unsafe {
                    crate::mac::EVP_MAC_fetch(
                        core::ptr::null_mut(),
                        hmac.as_ptr(),
                        core::ptr::null(),
                    )
                };
                let hctx = crate::mac::EVP_MAC_CTX_new(m);
                // SAFETY: application callback with fresh contexts and two
                // 16-byte writable buffers (OpenSSL contract).
                let r = unsafe { f(ssl, name.as_mut_ptr(), iv.as_mut_ptr(), cctx, hctx, e) };
                if r > 0 {
                    // SAFETY: (a)–(c) context initialised by the callback.
                    mac_len = unsafe { evp_mac_label(hctx, mac) };
                }
                // SAFETY: (a)–(c) owned context, freed once.
                unsafe { crate::mac::EVP_MAC_CTX_free(hctx) };
                r
            }
            TicketKeyCb::Hmac(f) => {
                let hctx = crate::hmac::HMAC_CTX_new();
                // SAFETY: application callback with fresh contexts and two
                // 16-byte writable buffers (OpenSSL contract).
                let r = unsafe { f(ssl, name.as_mut_ptr(), iv.as_mut_ptr(), cctx, hctx, e) };
                if r > 0 {
                    // SAFETY: (a)–(c) context keyed by the callback.
                    mac_len = unsafe { hmac_label(hctx, mac) };
                }
                // SAFETY: (a)–(c) owned context, freed once.
                unsafe { crate::hmac::HMAC_CTX_free(hctx) };
                r
            }
        };
        // SAFETY: (a)–(c) owned capture context.
        let key = unsafe { crate::cipher::captured_ticket_key(cctx) };
        // SAFETY: (a)–(c) owned context, freed once.
        unsafe { crate::cipher::EVP_CIPHER_CTX_free(cctx) };
        if r < 0 {
            return Some(Err(Error::internal("ticket key callback failed")));
        }
        if r == 0 {
            return None;
        }
        let Some(key) = key else {
            return Some(Err(Error::internal(
                "ticket key callback: no AES key set (EVP_EncryptInit_ex / EVP_DecryptInit_ex)",
            )));
        };
        let mut material = SecretBytes::zeroed(key.expose_secret().len() + mac_len);
        let (a, b) = material
            .expose_secret_mut()
            .split_at_mut(key.expose_secret().len());
        a.copy_from_slice(key.expose_secret());
        b.copy_from_slice(mac.get(..mac_len).unwrap_or_default());
        Some(AeadTicketer::derived(*name, material.expose_secret(), self.lifetime).map(|t| (t, r)))
    }

    /// Stateless encryption: application callback or context key; empty:
    /// no ticket.
    fn seal(&self, plain: &[u8]) -> Result<Vec<u8>, Error> {
        match self.ctx().and_then(|c| c.v1.ticket_key_cb) {
            Some(cb) => {
                let (mut name, mut iv) = ([0u8; 16], [0u8; 16]);
                match self.app_key(cb, &mut name, &mut iv, true) {
                    None => Ok(Vec::new()),
                    Some(Err(e)) => Err(e),
                    Some(Ok((t, _))) => t.encrypt(plain),
                }
            }
            None => match &self.default {
                Some(t) => t.encrypt(plain),
                None => Ok(Vec::new()),
            },
        }
    }

    /// Stateless decryption: `Ok(None)` for an unknown ticket, an error
    /// if the application callback fails (handshake aborted, as OpenSSL).
    fn open(&self, ticket: &[u8]) -> Result<Option<SecretBytes>, Error> {
        let Some(cb) = self.ctx().and_then(|c| c.v1.ticket_key_cb) else {
            return Ok(self.default.as_ref().and_then(|t| t.decrypt(ticket)));
        };
        let Some(mut name) = tls_proto::ticket::ticket_key_name(ticket) else {
            return Ok(None);
        };
        let mut iv = [0u8; 16];
        if let Some(rest) = ticket.get(16..32) {
            iv.copy_from_slice(rest);
        }
        let Some((t, r)) = self.app_key(cb, &mut name, &mut iv, false).transpose()? else {
            return Ok(None);
        };
        let plain = t.decrypt(ticket);
        self.renew
            .store(r == 2, std::sync::atomic::Ordering::Relaxed);
        Ok(plain)
    }
}

/// Label authenticated with the application's ticket HMAC key: its output
/// is part of the ticket key material.
const LABEL: &[u8] = b"OpenTLS ticket key";

/// HMAC of [`LABEL`] under the key set in `hctx` by the application
/// (`EVP_MAC_CTX_set_params`); length written in `out` (0: failure).
///
/// # Safety
///
/// `hctx`: valid MAC context with no other access.
unsafe fn evp_mac_label(hctx: *mut crate::mac::EvpMacCtx, out: &mut [u8]) -> usize {
    let mut n = 0usize;
    // SAFETY: (a)–(c) valid context (contract); restart with its key.
    if unsafe { crate::mac::EVP_MAC_init(hctx, core::ptr::null(), 0, core::ptr::null()) } != 1 {
        return 0;
    }
    // SAFETY: (a)–(c) valid context; static label.
    if unsafe { crate::mac::EVP_MAC_update(hctx, LABEL.as_ptr(), LABEL.len()) } != 1 {
        return 0;
    }
    // SAFETY: (a)–(c) valid context; `out` writable over its length.
    let ok = unsafe { crate::mac::EVP_MAC_final(hctx, out.as_mut_ptr(), &raw mut n, out.len()) };
    if ok == 1 { n.min(out.len()) } else { 0 }
}

/// HMAC of [`LABEL`] under the key set in `hctx` by the application
/// (`HMAC_Init_ex`); length written in `out` (0: failure).
///
/// # Safety
///
/// `hctx`: valid HMAC context with no other access; `out` at least 64 bytes.
unsafe fn hmac_label(hctx: *mut crate::hmac::HmacCtx, out: &mut [u8]) -> usize {
    let mut n: core::ffi::c_uint = 0;
    let null = core::ptr::null_mut();
    // SAFETY: (a)–(c) valid context (contract); restart with its key.
    if unsafe { crate::hmac::HMAC_Init_ex(hctx, core::ptr::null(), 0, core::ptr::null(), null) }
        != 1
    {
        return 0;
    }
    // SAFETY: (a)–(c) valid context; static label.
    if unsafe { crate::hmac::HMAC_Update(hctx, LABEL.as_ptr(), LABEL.len()) } != 1 {
        return 0;
    }
    if out.len() < 64 {
        return 0;
    }
    // SAFETY: (a)–(c) valid context; `out` writable for 64 bytes (checked),
    // the largest HMAC output.
    let ok = unsafe { crate::hmac::HMAC_Final(hctx, out.as_mut_ptr(), &raw mut n) };
    if ok == 1 {
        usize::try_from(n).unwrap_or(0).min(out.len())
    } else {
        0
    }
}

impl Ticketer for ServerTicketer {
    fn lifetime(&self) -> u32 {
        self.lifetime
    }

    fn tickets_after_resumption(&self, tls13: bool, configured: u8) -> u8 {
        // Like OpenSSL: with an application key callback, only when it
        // returned 2 (renewal); otherwise one ticket in TLS 1.3, none in
        // TLS 1.2.
        let app_keys = !self.stateful && self.ctx().is_some_and(|c| c.v1.ticket_key_cb.is_some());
        let renew = if app_keys {
            self.renew.load(std::sync::atomic::Ordering::Relaxed)
        } else {
            tls13
        };
        if renew { configured.min(1) } else { 0 }
    }

    fn encrypt(&self, plain: &[u8]) -> Result<Vec<u8>, Error> {
        let tls13 = ServerSession::decode(plain)
            .is_some_and(|s| s.cipher_suite().version() == ProtocolVersion::Tls13);
        let mut id = [0u8; tls_proto::ticket::SESSION_ID_LEN];
        if self.stateful {
            crypto_core::rand::bytes(&mut id)?;
            self.created(plain, &id, true)?;
            return Ok(id.to_vec());
        }
        let ticket = self.seal(plain)?;
        if ticket.is_empty() {
            return Ok(ticket);
        }
        // TLS 1.3: random identifier per ticket; TLS 1.2: empty (no
        // callback, as OpenSSL).
        let id: &[u8] = if tls13 {
            crypto_core::rand::bytes(&mut id)?;
            &id
        } else {
            &[]
        };
        self.created(plain, id, false)?;
        Ok(ticket)
    }

    fn decrypt(&self, ticket: &[u8]) -> Option<SecretBytes> {
        self.decrypt_checked(ticket).ok().flatten()
    }

    fn decrypt_checked(&self, ticket: &[u8]) -> Result<Option<SecretBytes>, Error> {
        if self.stateful {
            return Ok(self.find_session(ticket));
        }
        let Some(plain) = self.open(ticket)? else {
            return Ok(None);
        };
        // The resumed session becomes the connection's (no identifier).
        if let Some(state) = ServerSession::decode(plain.expose_secret()) {
            let sess = new_server_session(state, &[], &self.sid_ctx(), self.verify_result);
            super::conn::v1_adopt_session(self.ssl as *mut Ssl, sess);
        }
        Ok(Some(plain))
    }
}

impl SessionStore for ServerTicketer {
    fn store(&self, id: &[u8], state: &[u8]) {
        let _ = self.created(state, id, true);
    }

    fn find(&self, id: &[u8]) -> Option<SecretBytes> {
        self.find_session(id)
    }
}

/// Unused argument placeholder for callbacks without one.
const _: Option<*mut c_void> = None;
/// Byte type of identifiers.
const _: Option<c_uchar> = None;
