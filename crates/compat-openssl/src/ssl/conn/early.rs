//! TLS 1.3 early data (0-RTT) through the C ABI: `SSL_write_early_data`
//! (client), `SSL_read_early_data` (server), `SSL_CTX_set_max_early_data`,
//! `SSL_set_max_early_data` and the receive limits.
//!
//! Like OpenSSL, 0-RTT only exists if the application explicitly asks for
//! it on the connection:
//!
//! - the client offers early data only if `SSL_write_early_data` is called
//!   before the handshake, with a session set whose ticket allows it
//!   (otherwise `ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED`); a direct
//!   `SSL_connect` never offers any;
//! - the server advertises 0-RTT in its tickets as soon as `max_early_data`
//!   is non-zero, but accepts it only on a connection opened by
//!   `SSL_read_early_data`: otherwise the data is skipped and the client
//!   sees it rejected (never data accepted that the application would not
//!   read);
//! - a ticket serves for 0-RTT only once (anti-replay registry per
//!   `SSL_CTX`, RFC 8446 §8.1), within `tls-proto`'s freshness window.
//!
//! This data can be replayed by an attacker and is not forward secret
//! (RFC 8446 §2.3, §8, decisions.md §1.20): the application must only use it
//! for idempotent requests.
//!
//! Intentional differences:
//!
//! - the server sends no data before the client's `Finished`
//!   (server-side `SSL_write_early_data`, "0.5-RTT" to an unauthenticated
//!   client): explicit rejection;
//! - tickets advertise `min(max_early_data, recv_max_early_data)`;
//! - `SSL_READ_EARLY_DATA_FINISH` is returned at the end of the handshake
//!   (OpenSSL: at `EndOfEarlyData`, which the client sends with its
//!   `Finished`); the following `SSL_accept` returns 1 immediately.

use super::{Conn, ERROR_NONE, ERROR_SSL, ERROR_WANT_WRITE, Inner, Ssl, fire_events, ssl_mut};
use crate::ffi;
use crate::ssl::ctx::Settings;
use crate::ssl::{Role, raise_ssl, reason};
use core::cell::RefMut;
use core::ffi::{CStr, c_int, c_void};
use std::sync::Arc;
use tls_proto::config::ServerConfig;
use tls_proto::ticket::AntiReplay;
use tls_proto::{EarlyDataStatus, Error};

/// `SSL_READ_EARLY_DATA_ERROR`.
const READ_EARLY_DATA_ERROR: c_int = 0;
/// `SSL_READ_EARLY_DATA_SUCCESS`.
const READ_EARLY_DATA_SUCCESS: c_int = 1;
/// `SSL_READ_EARLY_DATA_FINISH`.
const READ_EARLY_DATA_FINISH: c_int = 2;

/// Cap on one copied early read (the rest waits for the next call).
const READ_CHUNK_MAX: usize = 1 << 20;

/// Early data state of a connection (OpenSSL's `early_data_state`,
/// reduced).
#[derive(Default)]
pub(super) enum Early {
    /// No 0-RTT requested.
    #[default]
    None,
    /// Client: early data being sent.
    Writing {
        /// Bytes still allowed by the ticket.
        left: usize,
        /// Write interrupted (`SSL_ERROR_WANT_WRITE`): length taken.
        retry: Option<usize>,
    },
    /// Server: reading early data (`SSL_read_early_data`).
    Reading,
    /// Server: `SSL_READ_EARLY_DATA_FINISH` returned.
    Finished,
}

impl Early {
    /// Client: early data requested by the application?
    pub(super) const fn writing(&self) -> bool {
        matches!(self, Self::Writing { .. })
    }

    /// Server: 0-RTT advertised in tickets if `max_early_data` is non-zero,
    /// accepted only on a connection opened by `SSL_read_early_data`.
    pub(super) fn server_config(
        &self,
        cfg: ServerConfig,
        s: &Settings,
        anti_replay: Option<Arc<tls_proto::ticket::StrikeRegister>>,
        ssl: usize,
    ) -> Result<ServerConfig, Error> {
        let max = s.max_early_data.min(s.recv_max_early_data);
        let Some(ar) = anti_replay.filter(|_| max > 0) else {
            return Ok(cfg);
        };
        let ar: Arc<dyn AntiReplay> = match s.allow_early_data_cb {
            (Some(cb), arg) => Arc::new(AllowEarlyData {
                inner: ar,
                cb,
                ssl,
                arg,
            }),
            (None, _) => ar,
        };
        let cfg = cfg.with_early_data(max, ar)?;
        Ok(if matches!(self, Self::Reading) {
            cfg
        } else {
            cfg.with_early_data_refused()
        })
    }
}

/// `SSL_allow_early_data_cb_fn`.
pub type AllowEarlyDataCb = Option<unsafe extern "C" fn(*mut Ssl, *mut c_void) -> c_int>;

/// Anti-replay registry consulting `SSL_CTX_set_allow_early_data_cb` first:
/// `tls-proto` asks it only once every other 0-RTT condition holds (ticket,
/// suite, ALPN, freshness), which is when OpenSSL calls the callback. A
/// refusal keeps the resumption, without 0-RTT, as OpenSSL does.
struct AllowEarlyData {
    /// The context's registry.
    inner: Arc<tls_proto::ticket::StrikeRegister>,
    /// Application callback.
    cb: unsafe extern "C" fn(*mut Ssl, *mut c_void) -> c_int,
    /// Connection (address; it owns the handshake that calls this object).
    ssl: usize,
    /// Callback argument (address).
    arg: usize,
}

impl AntiReplay for AllowEarlyData {
    fn first_use(&self, id: &[u8; 32], now_ms: u64, expires_ms: u64) -> bool {
        // SAFETY: application callback with its argument; the `SSL` lives
        // during its handshake (it owns the connection calling this).
        let allowed = unsafe { (self.cb)(self.ssl as *mut Ssl, self.arg as *mut c_void) } != 0;
        allowed && self.inner.first_use(id, now_ms, expires_ms)
    }
}

/// Call outside the expected state (`ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED`).
fn should_not(func: &CStr, why: Option<&str>) {
    raise_ssl(crate::err::reason::SHOULD_NOT_HAVE_BEEN_CALLED, func, why);
}

impl Inner {
    /// Client-side `SSL_write_early_data`: bytes taken, or `Err` after a
    /// recorded error (`last_error` set).
    fn write_early(&mut self, data: &[u8]) -> Result<usize, ()> {
        let func = c"SSL_write_early_data";
        if let Early::Writing { retry: Some(n), .. } = self.early {
            // Repeated call after `SSL_ERROR_WANT_WRITE`: finish flushing.
            if data.len() < n {
                raise_ssl(reason::BAD_WRITE_RETRY, func, None);
                self.last_error = ERROR_SSL;
                return Err(());
            }
            return match self.flush() {
                Ok(()) => {
                    if let Early::Writing { retry, .. } = &mut self.early {
                        *retry = None;
                    }
                    self.last_error = ERROR_NONE;
                    Ok(n)
                }
                Err(s) => {
                    self.stop(s, func);
                    Err(())
                }
            };
        }
        match self.early {
            Early::None => {
                let role = self.sh().role.get();
                let left = self
                    .session_in
                    .as_ref()
                    .map_or(0, |(s, _)| s.max_early_data());
                // Like OpenSSL: declared client (`SSL_set_connect_state` or
                // client method; `TLS_method` alone means server).
                if role != Role::Client || self.conn.is_some() || self.quic.is_some() || left == 0 {
                    should_not(func, None);
                    self.last_error = ERROR_SSL;
                    return Err(());
                }
                self.early = Early::Writing {
                    left: usize::try_from(left).unwrap_or(usize::MAX),
                    retry: None,
                };
                if !self.start() {
                    self.early = Early::None;
                    self.last_error = ERROR_SSL;
                    return Err(());
                }
            }
            Early::Writing { .. } => {}
            Early::Reading | Early::Finished => {
                should_not(func, None);
                self.last_error = ERROR_SSL;
                return Err(());
            }
        }
        let Early::Writing { left, .. } = self.early else {
            return Err(());
        };
        if data.len() > left {
            raise_ssl(reason::TOO_MUCH_EARLY_DATA, func, None);
            self.last_error = ERROR_SSL;
            return Err(());
        }
        let sent = match &mut self.conn {
            Some(Conn::Client(c)) => c.write_early_data(data),
            _ => Err(Error::internal("missing client connection")),
        };
        match sent {
            Ok(n) if n == data.len() => {}
            Ok(_) => {
                raise_ssl(reason::TOO_MUCH_EARLY_DATA, func, None);
                self.last_error = ERROR_SSL;
                return Err(());
            }
            // Handshake too far along (server response processed): no more
            // early data possible.
            Err(Error::InvalidConfig(why)) => {
                should_not(func, Some(why));
                self.last_error = ERROR_SSL;
                return Err(());
            }
            Err(e) => {
                let s = self.fatal(&e, func);
                self.stop(s, func);
                return Err(());
            }
        }
        if let Early::Writing { left, .. } = &mut self.early {
            *left -= data.len();
        }
        match self.flush() {
            Ok(()) => {
                self.last_error = ERROR_NONE;
                Ok(data.len())
            }
            Err(super::Stop::WantWrite) => {
                if let Early::Writing { retry, .. } = &mut self.early {
                    *retry = Some(data.len());
                }
                self.last_error = ERROR_WANT_WRITE;
                Err(())
            }
            Err(s) => {
                self.stop(s, func);
                Err(())
            }
        }
    }

    /// Server-side `SSL_read_early_data`: (`SSL_READ_EARLY_DATA_*`, bytes read).
    fn read_early(&mut self, buf: &mut [u8]) -> (c_int, usize) {
        let func = c"SSL_read_early_data";
        match self.early {
            Early::None => {
                // Like OpenSSL: server (`SSL_set_accept_state`, server method,
                // or `TLS_method` without role), before the handshake.
                if self.sh().role.get() == Role::Client
                    || self.conn.is_some()
                    || self.quic.is_some()
                {
                    should_not(func, None);
                    self.last_error = ERROR_SSL;
                    return (READ_EARLY_DATA_ERROR, 0);
                }
                self.sh().role.set(Role::Server);
                self.early = Early::Reading;
                if !self.start() {
                    self.early = Early::None;
                    self.last_error = ERROR_SSL;
                    return (READ_EARLY_DATA_ERROR, 0);
                }
            }
            Early::Reading => {}
            Early::Writing { .. } | Early::Finished => {
                should_not(func, None);
                self.last_error = ERROR_SSL;
                return (READ_EARLY_DATA_ERROR, 0);
            }
        }
        loop {
            if let Err(s) = self.flush() {
                self.stop(s, func);
                return (READ_EARLY_DATA_ERROR, 0);
            }
            match self.run_pending(func) {
                Ok(true) => continue,
                Ok(false) => {}
                Err(s) => {
                    self.stop(s, func);
                    return (READ_EARLY_DATA_ERROR, 0);
                }
            }
            let Some(Conn::Server(c)) = &mut self.conn else {
                self.last_error = ERROR_SSL;
                return (READ_EARLY_DATA_ERROR, 0);
            };
            let n = c.read_early_data(buf);
            if n > 0 {
                self.last_error = ERROR_NONE;
                return (READ_EARLY_DATA_SUCCESS, n);
            }
            // `ClientHello` processed without 0-RTT accepted, or handshake
            // finished (`EndOfEarlyData` and `Finished` received): no more
            // early data to read.
            let hello_done = c.cipher_suite().is_some();
            if !c.is_handshaking()
                || (hello_done && c.early_data_status() != EarlyDataStatus::Accepted)
            {
                self.early = Early::Finished;
                self.last_error = ERROR_NONE;
                return (READ_EARLY_DATA_FINISH, 0);
            }
            if self.inbuf.is_empty()
                && let Err(s) = self.fill()
            {
                self.stop(s, func);
                return (READ_EARLY_DATA_ERROR, 0);
            }
            if let Err(s) = self.feed(func) {
                self.stop(s, func);
                return (READ_EARLY_DATA_ERROR, 0);
            }
        }
    }
}

/// `SSL_write_early_data`: sends early data (client, before the handshake,
/// with a session set that allows it). 1 and `*written = num`, or 0
/// (`SSL_get_error`: `SSL_ERROR_WANT_WRITE` to retry, or error).
///
/// # Safety
///
/// `s`: null or a valid connection; `buf` readable for `num` bytes;
/// `written` null or writable.
#[unsafe(export_name = "opentls_libssl_SSL_write_early_data")]
pub unsafe extern "C" fn SSL_write_early_data(
    s: *mut Ssl,
    buf: *const c_void,
    num: usize,
    written: *mut usize,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(mut x) = (unsafe { ssl_mut(s) }) else {
            return 0;
        };
        if x.sh().role.get() == Role::Server && !matches!(x.early, Early::Writing { .. }) {
            // 0.5-RTT: data to a client not yet authenticated.
            should_not(
                c"SSL_write_early_data",
                Some("OpenTLS: no server sending before the client Finished"),
            );
            x.last_error = ERROR_SSL;
            return 0;
        }
        // SAFETY: (a) `ffi::bytes` refuses a null `buf.cast()` with a non-zero
        // length, alignment 1; (b) `buf.cast()` readable over `num` bytes (C
        // contract); (c) read only, not modified during the call.
        let Some(data) = (unsafe { ffi::bytes(buf.cast(), num) }) else {
            raise_ssl(
                crate::err::reason::PASSED_NULL_PARAMETER,
                c"SSL_write_early_data",
                None,
            );
            x.last_error = ERROR_SSL;
            return 0;
        };
        let r = x.write_early(data);
        drop(x);
        // SAFETY: contract forwarded (state released).
        unsafe { fire_events(s) };
        match r {
            Ok(n) => {
                // SAFETY: (a) `written`: nullness tested by `ffi::set`,
                // unaligned write; (b) writable for one value (C contract); (c)
                // exclusive during the call.
                unsafe { ffi::set(written, n) };
                1
            }
            Err(()) => 0,
        }
    })
}

/// `SSL_read_early_data`: reads early data (server, before `SSL_accept`).
/// `SSL_READ_EARLY_DATA_SUCCESS` (1) with bytes, `SSL_READ_EARLY_DATA_FINISH`
/// (2) when there is no more (then `SSL_accept`), `SSL_READ_EARLY_DATA_ERROR`
/// (0) otherwise (`SSL_get_error`).
///
/// # Safety
///
/// `s`: null or a valid connection; `buf` writable for `num` bytes;
/// `readbytes` null or writable.
#[unsafe(export_name = "opentls_libssl_SSL_read_early_data")]
pub unsafe extern "C" fn SSL_read_early_data(
    s: *mut Ssl,
    buf: *mut c_void,
    num: usize,
    readbytes: *mut usize,
) -> c_int {
    ffi::guard(READ_EARLY_DATA_ERROR, || {
        // SAFETY: (a) `readbytes`: nullness tested by `ffi::set`, unaligned
        // write; (b) writable for one value (C contract); (c) exclusive during
        // the call.
        unsafe { ffi::set(readbytes, 0) };
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(mut x) = (unsafe { ssl_mut(s) }) else {
            return READ_EARLY_DATA_ERROR;
        };
        if buf.is_null() && num > 0 {
            raise_ssl(
                crate::err::reason::PASSED_NULL_PARAMETER,
                c"SSL_read_early_data",
                None,
            );
            x.last_error = ERROR_SSL;
            return READ_EARLY_DATA_ERROR;
        }
        let mut tmp = vec![0u8; num.min(READ_CHUNK_MAX)];
        let (r, n) = x.read_early(&mut tmp);
        drop(x);
        // SAFETY: contract forwarded (state released).
        unsafe { fire_events(s) };
        if n > 0 {
            // SAFETY: `buf` writable for `num ≥ n` bytes (contract).
            unsafe { ffi::write(buf.cast(), tmp.get(..n).unwrap_or_default()) };
            // SAFETY: (a) `readbytes`: nullness tested by `ffi::set`, unaligned
            // write; (b) writable for one value (C contract); (c) exclusive
            // during the call.
            unsafe { ffi::set(readbytes, n) };
        }
        r
    })
}

/// Connection settings (also during a server callback).
///
/// # Safety
///
/// `s`: null or a valid connection.
unsafe fn settings<'a>(s: *mut Ssl) -> Option<RefMut<'a, Settings>> {
    // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) exclusive borrow for the call (the C API forbids concurrent
    // use of one object).
    unsafe { super::late::cb_settings(s) }
}

/// Defines `SSL_set_*` / `SSL_get_*` for a `u32` 0-RTT setting.
macro_rules! early_ssl_api {
    ($set:ident, $get:ident, $field:ident) => {
        #[doc = concat!("`", stringify!($set), "` (0-RTT, server; before the handshake).")]
        ///
        /// # Safety
        ///
        /// `s`: null or a valid connection.
        #[unsafe(export_name = concat!("opentls_libssl_", stringify!($set)))]
        pub unsafe extern "C" fn $set(s: *mut Ssl, n: u32) -> c_int {
            ffi::guard(0, || {
                // SAFETY: (a) `s`: null (gives `None`) or a live object handed
                // out by this library (C contract), aligned by its `Box`; (b)
                // valid for the whole object; (c) exclusive borrow for the call
                // (the C API forbids concurrent use of one object).
                unsafe { settings(s) }.map_or(0, |mut x| {
                    x.$field = n;
                    1
                })
            })
        }

        #[doc = concat!("`", stringify!($get), "`.")]
        ///
        /// # Safety
        ///
        /// `s`: null or a valid connection.
        #[unsafe(export_name = concat!("opentls_libssl_", stringify!($get)))]
        pub unsafe extern "C" fn $get(s: *const Ssl) -> u32 {
            ffi::guard(0, || {
                // SAFETY: (a) `s`: null (gives `None`) or a live object handed
                // out by this library (C contract), aligned by its `Box`; (b)
                // valid for the whole object; (c) shared borrow, no write to it
                // during the call.
                unsafe { super::late::read_settings(s, |x| x.$field) }.unwrap_or(0)
            })
        }
    };
}

early_ssl_api!(
    SSL_set_max_early_data,
    SSL_get_max_early_data,
    max_early_data
);
early_ssl_api!(
    SSL_set_recv_max_early_data,
    SSL_get_recv_max_early_data,
    recv_max_early_data
);

/// `SSL_CTX_set_allow_early_data_cb`: server-side veto on 0-RTT, asked once
/// every other condition holds.
///
/// # Safety
///
/// `ctx`: null or a valid context; `arg` is only handed back to `cb`.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_set_allow_early_data_cb")]
pub unsafe extern "C" fn SSL_CTX_set_allow_early_data_cb(
    ctx: *mut crate::ssl::ctx::SslCtx,
    cb: AllowEarlyDataCb,
    arg: *mut c_void,
) {
    ffi::guard((), || {
        // SAFETY: (a)–(c) null or a valid context with no other access
        // during the call (contract forwarded to `ctx_settings`).
        if let Some(s) = unsafe { crate::ssl::ctx::ctx_settings(ctx) } {
            s.allow_early_data_cb = (cb, arg as usize);
        }
    });
}

/// `SSL_set_allow_early_data_cb`.
///
/// # Safety
///
/// `s`: null or a valid connection; `arg` is only handed back to `cb`.
#[unsafe(export_name = "opentls_libssl_SSL_set_allow_early_data_cb")]
pub unsafe extern "C" fn SSL_set_allow_early_data_cb(
    s: *mut Ssl,
    cb: AllowEarlyDataCb,
    arg: *mut c_void,
) {
    ffi::guard((), || {
        // SAFETY: (a)–(c) null or a valid connection, borrowed exclusively
        // for the call (`ssl_mut`).
        if let Some(mut x) = unsafe { ssl_mut(s) } {
            x.s.allow_early_data_cb = (cb, arg as usize);
        }
    });
}
