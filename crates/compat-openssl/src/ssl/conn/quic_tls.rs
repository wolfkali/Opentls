//! TLS interface for an external QUIC stack (OpenSSL 3.5+ / 4.0:
//! `SSL_set_quic_tls_cbs`, `SSL_set_quic_tls_transport_params`,
//! `SSL_set_quic_tls_early_data_enabled`; decisions.md §1.21) on top of
//! `tls-proto`'s QUIC mode (RFC 9001 §4, §8).
//!
//! The QUIC stack (ngtcp2, a web server's...) carries the CRYPTO data and
//! protects its own packets; the connection only does the TLS 1.3 handshake.
//! `SSL_do_handshake` (then `SSL_read*` for post-handshake messages):
//!
//! 1. collects, under the state borrow, what `tls-proto` hands to QUIC, in
//!    the order OpenSSL's interface expects: a level's CRYPTO data is sent
//!    only after that level's send secret and before the next one; the
//!    server's transport parameters reach the client before the 1-RTT
//!    secrets;
//! 2. hands these actions over through the callbacks, **outside any
//!    borrow**: the QUIC stack may call back into the API
//!    (`SSL_get_current_cipher` to derive its keys, `SSL_get_app_data`...);
//! 3. reads one CRYPTO record (`crypto_recv_rcd`), copies it, releases it
//!    immediately (`crypto_release_rcd`) and passes it to `tls-proto` at the
//!    current receive level.
//!
//! The server receives the client's parameters while processing the
//! `ClientHello` (`got_transport_params`) and may set its own there
//! (`SSL_set_quic_tls_transport_params`): they are read from the shared
//! state, accessible during the callback.
//!
//! Intentional differences from OpenSSL:
//!
//! - a server accepting 0-RTT declares its handshake finished only at the
//!   client's `Finished` (OpenSSL returns 1 right after its own flight and
//!   finishes in `SSL_read`);
//! - a rejected 0-RTT (ticket already used, server without 0-RTT) does not
//!   prevent resumption (RFC 8446 §4.2.10), whereas OpenSSL does a full
//!   handshake again;
//! - packet protection stays with the QUIC stack: `libngtcp2_crypto_ossl`
//!   asks libcrypto for AES-ECB and raw ChaCha20 for header protection,
//!   refused by OpenTLS (CLAUDE.md §0.2); a stack that protects its packets
//!   with its own code works.
//!
//! Validation: `crates/compat-openssl/tests/diff/libssl_quic_tls.c`.

use super::{
    Conn, ERROR_NONE, ERROR_SSL, ERROR_WANT_READ, ERROR_WANT_WRITE, Inner, Ssl, fire_events, outer,
    ssl_mut, ssl_ref,
};
use crate::ffi;
use crate::ssl::{Role, TLS1_3_VERSION, raise_ssl, raise_tls, reason};
use core::ffi::{CStr, c_int, c_uchar, c_void};
use crypto_core::secret::SecretBytes;
use std::collections::VecDeque;
use tls_proto::Error;
use tls_proto::quic::tls::{
    KeyChange, Level, MAX_TRANSPORT_PARAMETERS_LEN, TransportParametersResponder,
};

/// `OSSL_DISPATCH`.
#[repr(C)]
pub struct OsslDispatch {
    /// Function identifier (0: end of the array).
    function_id: c_int,
    /// Function (type depends on the identifier).
    function: Option<unsafe extern "C" fn()>,
}

/// `OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_SEND`.
const CRYPTO_SEND: c_int = 2001;
/// `OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_RECV_RCD`.
const CRYPTO_RECV_RCD: c_int = 2002;
/// `OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_RELEASE_RCD`.
const CRYPTO_RELEASE_RCD: c_int = 2003;
/// `OSSL_FUNC_SSL_QUIC_TLS_YIELD_SECRET`.
const YIELD_SECRET: c_int = 2004;
/// `OSSL_FUNC_SSL_QUIC_TLS_GOT_TRANSPORT_PARAMS`.
const GOT_TRANSPORT_PARAMS: c_int = 2005;
/// `OSSL_FUNC_SSL_QUIC_TLS_ALERT`.
const ALERT: c_int = 2006;
/// Longest callback array read (traversal bound).
const MAX_DISPATCH: usize = 64;

/// `OSSL_RECORD_PROTECTION_LEVEL_EARLY`.
const PROT_EARLY: u32 = 1;
/// `OSSL_RECORD_PROTECTION_LEVEL_HANDSHAKE`.
const PROT_HANDSHAKE: u32 = 2;
/// `OSSL_RECORD_PROTECTION_LEVEL_APPLICATION`.
const PROT_APPLICATION: u32 = 3;

/// `SSL_EARLY_DATA_NOT_SENT`.
const EARLY_DATA_NOT_SENT: c_int = 0;
/// `SSL_EARLY_DATA_REJECTED`.
const EARLY_DATA_REJECTED: c_int = 1;
/// `SSL_EARLY_DATA_ACCEPTED`.
const EARLY_DATA_ACCEPTED: c_int = 2;

/// CRYPTO data to send (may be partially consumed).
type SendCb =
    unsafe extern "C" fn(*mut Ssl, *const c_uchar, usize, *mut usize, *mut c_void) -> c_int;
/// Received CRYPTO record (lent until `ReleaseCb`).
type RecvCb = unsafe extern "C" fn(*mut Ssl, *mut *const c_uchar, *mut usize, *mut c_void) -> c_int;
/// End of the record loan.
type ReleaseCb = unsafe extern "C" fn(*mut Ssl, usize, *mut c_void) -> c_int;
/// New secret (level, direction 1 = send).
type SecretCb =
    unsafe extern "C" fn(*mut Ssl, u32, c_int, *const c_uchar, usize, *mut c_void) -> c_int;
/// Peer transport parameters.
type ParamsCb = unsafe extern "C" fn(*mut Ssl, *const c_uchar, usize, *mut c_void) -> c_int;
/// Alert to forward (`CRYPTO_ERROR`).
type AlertCb = unsafe extern "C" fn(*mut Ssl, c_uchar, *mut c_void) -> c_int;

/// QUIC stack callbacks and their argument.
#[derive(Clone, Copy)]
pub(super) struct Callbacks {
    /// `crypto_send`.
    send: SendCb,
    /// `crypto_recv_rcd`.
    recv: RecvCb,
    /// `crypto_release_rcd`.
    release: ReleaseCb,
    /// `yield_secret`.
    secret: SecretCb,
    /// `got_transport_params`.
    params: ParamsCb,
    /// `alert`.
    alert: AlertCb,
    /// Application argument.
    arg: *mut c_void,
}

/// Action handed to the QUIC stack outside any state borrow.
enum Action {
    /// CRYPTO data at the current send level.
    Send(Vec<u8>),
    /// Traffic secret.
    Secret {
        /// `OSSL_RECORD_PROTECTION_LEVEL_*`.
        level: u32,
        /// Send direction?
        write: bool,
        /// Secret (wiped on release).
        secret: SecretBytes,
    },
    /// Server transport parameters (client).
    Params(Vec<u8>),
    /// Alert of the fatal error.
    Alert(u8),
}

/// QUIC state of a connection.
pub(super) struct QuicState {
    /// Rappels.
    cbs: Callbacks,
    /// 0-RTT enabled (`SSL_set_quic_tls_early_data_enabled`).
    early: bool,
    /// Level of the received CRYPTO data (last receive secret handed over).
    read_level: Level,
    /// Actions not yet handed over (partial send).
    queue: VecDeque<Action>,
    /// Peer parameters handed over (client).
    params_given: bool,
    /// Fatal failure: nothing goes through any more.
    failed: bool,
}

/// Connection in QUIC mode?
///
/// # Safety
///
/// `p`: null or a valid connection.
pub(super) unsafe fn is_quic(p: *const Ssl) -> bool {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    unsafe { ssl_ref(p) }.is_some_and(|x| x.quic.is_some())
}

/// OpenSSL protection level.
const fn prot_level(l: Level) -> u32 {
    match l {
        Level::Initial | Level::Handshake => PROT_HANDSHAKE,
        Level::OneRtt => PROT_APPLICATION,
    }
}

impl Inner {
    /// 0-RTT requested by the application.
    pub(super) fn quic_early(&self) -> bool {
        self.quic.as_ref().is_some_and(|q| q.early)
    }

    /// Local transport parameters set.
    pub(super) fn quic_params(&self) -> Option<Vec<u8>> {
        self.sh().quic_params.borrow().clone()
    }

    /// Rappels (mode QUIC).
    fn quic_cbs(&self) -> Option<Callbacks> {
        self.quic.as_ref().map(|q| q.cbs)
    }

    /// Collects what `tls-proto` hands to QUIC (see the module docs).
    fn quic_collect(&mut self) {
        let (Some(q), Some(c)) = (self.quic.as_deref_mut(), self.conn.as_mut()) else {
            return;
        };
        if q.failed {
            return;
        }
        let client = matches!(c, Conn::Client(_));
        let mut data: VecDeque<(Level, Vec<u8>)> = VecDeque::new();
        let mut keys: Vec<KeyChange> = Vec::new();
        let (zero, peer) = on_conn!(c, |x| {
            while let Some(d) = x.quic_write_handshake() {
                data.push_back(d);
            }
            while let Some(k) = x.quic_next_key() {
                keys.push(k);
            }
            (
                x.quic_zero_rtt_key(),
                x.quic_peer_transport_parameters().map(<[u8]>::to_vec),
            )
        });
        let mut params = if client && !q.params_given {
            peer
        } else {
            None
        };
        let send_below = |q: &mut QuicState, data: &mut VecDeque<(Level, Vec<u8>)>, l: Level| {
            while data.front().is_some_and(|(dl, _)| *dl < l) {
                if let Some((_, d)) = data.pop_front() {
                    q.queue.push_back(Action::Send(d));
                }
            }
        };
        // ClientHello / ServerHello, then the 0-RTT secret.
        send_below(q, &mut data, Level::Handshake);
        if let Some((_, secret)) = zero {
            q.queue.push_back(Action::Secret {
                level: PROT_EARLY,
                write: client,
                secret,
            });
        }
        for k in keys {
            let KeyChange {
                level,
                write,
                secret,
                ..
            } = k;
            if level == Level::OneRtt
                && let Some(p) = params.take()
            {
                q.queue.push_back(Action::Params(p));
                q.params_given = true;
            }
            if write {
                send_below(q, &mut data, level);
            } else {
                q.read_level = level;
            }
            q.queue.push_back(Action::Secret {
                level: prot_level(level),
                write,
                secret,
            });
        }
        for (_, d) in data {
            q.queue.push_back(Action::Send(d));
        }
        if let Some(p) = params {
            q.queue.push_back(Action::Params(p));
            q.params_given = true;
        }
    }

    /// Fatal error: recorded, alert handed to the QUIC stack.
    fn quic_fail(&mut self, e: Option<&Error>, func: &CStr) {
        if let Some(e) = e
            && !core::mem::take(&mut self.verify_reported)
        {
            raise_tls(e, func);
        }
        let alert = self
            .conn
            .as_ref()
            .and_then(|c| on_conn!(c, |x| x.quic_alert()));
        if let Some(q) = self.quic.as_deref_mut() {
            q.queue.clear();
            if let Some(a) = alert {
                q.queue.push_back(Action::Alert(a.to_u8()));
            }
            q.failed = true;
        }
        self.last_error = ERROR_SSL;
    }

    /// Passes a received CRYPTO record to the connection.
    fn quic_feed(&mut self, data: &[u8], func: &CStr) {
        let level = self.quic.as_ref().map_or(Level::Initial, |q| q.read_level);
        self.lend_settings();
        let r = match &mut self.conn {
            Some(c) => on_conn!(c, |x| x
                .quic_read_handshake(level, data)
                .and_then(|()| x.process())),
            None => Err(Error::internal("missing connection")),
        };
        self.take_settings();
        self.collect_sessions();
        if let Err(e) = r {
            self.quic_fail(Some(&e), func);
        }
    }
}

/// Stop handing over actions.
enum Halt {
    /// The stack took nothing: `SSL_ERROR_WANT_WRITE`.
    WantWrite,
    /// Callback refused: fatal.
    Refused,
}

/// Hands the queued actions over through the callbacks (state not
/// borrowed).
///
/// # Safety
///
/// `p`: valid connection; `cbs`: application callbacks.
unsafe fn execute(p: *mut Ssl, cbs: Callbacks, queue: &mut VecDeque<Action>) -> Result<(), Halt> {
    while let Some(a) = queue.front_mut() {
        let ok = match a {
            Action::Send(buf) => {
                while !buf.is_empty() {
                    let mut consumed = 0usize;
                    // SAFETY: application callback (`SSL_set_quic_tls_cbs` contract);
                    // `buf` readable over its length; `consumed` local and writable.
                    let r = unsafe {
                        (cbs.send)(p, buf.as_ptr(), buf.len(), &raw mut consumed, cbs.arg)
                    };
                    if r == 0 {
                        return Err(Halt::Refused);
                    }
                    if consumed == 0 {
                        return Err(Halt::WantWrite);
                    }
                    buf.drain(..consumed.min(buf.len()));
                }
                1
            }
            Action::Secret {
                level,
                write,
                secret,
            } => {
                let s = secret.expose_secret();
                // SAFETY: application callback; `s` readable over its length during
                // the call.
                unsafe {
                    (cbs.secret)(p, *level, c_int::from(*write), s.as_ptr(), s.len(), cbs.arg)
                }
            }
            Action::Params(v) => {
                // SAFETY: application callback; `v` readable over its length during
                // the call.
                unsafe { (cbs.params)(p, v.as_ptr(), v.len(), cbs.arg) }
            }
            Action::Alert(code) => {
                // SAFETY: application callback.
                unsafe { (cbs.alert)(p, *code, cbs.arg) }
            }
        };
        queue.pop_front();
        if ok == 0 {
            return Err(Halt::Refused);
        }
    }
    Ok(())
}

/// Goal of an advance.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Want {
    /// End of the handshake (`SSL_do_handshake`).
    Handshake,
    /// Post-handshake messages (`SSL_read*`), until exhausted.
    Read,
}

/// Advances the QUIC connection: 1 (handshake finished), or -1 with
/// `SSL_get_error` updated.
///
/// # Safety
///
/// `p`: null or a valid connection in QUIC mode.
pub(super) unsafe fn run(p: *mut Ssl, want: Want, func: &CStr) -> c_int {
    let r = loop {
        // 1. Gather (under a borrow).
        // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some((cbs, mut queue)) = (unsafe { ssl_mut(p) }).and_then(|mut x| {
            x.quic_collect();
            let cbs = x.quic_cbs()?;
            let queue = x
                .quic
                .as_deref_mut()
                .map(|q| core::mem::take(&mut q.queue))?;
            Some((cbs, queue))
        }) else {
            break -1;
        };
        // 2. Hand over (no borrow).
        // SAFETY: valid connection; application callbacks.
        let sent = unsafe { execute(p, cbs, &mut queue) };
        // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(mut x) = (unsafe { ssl_mut(p) }) else {
            break -1;
        };
        if let Some(q) = x.quic.as_deref_mut() {
            queue.append(&mut q.queue);
            q.queue = queue;
        }
        match sent {
            Ok(()) => {}
            Err(Halt::WantWrite) => {
                x.last_error = ERROR_WANT_WRITE;
                break -1;
            }
            Err(Halt::Refused) => {
                raise_ssl(reason::CALLBACK_FAILED, func, None);
                x.quic_fail(None, func);
                if let Some(q) = x.quic.as_deref_mut() {
                    q.queue.clear();
                }
                break -1;
            }
        }
        if x.quic.as_ref().is_some_and(|q| q.failed) {
            x.last_error = ERROR_SSL;
            break -1;
        }
        // 3. Suspended operation (peer verification), goal reached?
        match x.run_pending(func) {
            Ok(true) => continue,
            Ok(false) => {}
            Err(_) => {
                x.quic_fail(None, func);
                continue;
            }
        }
        let handshaking = x.conn.as_ref().is_none_or(|c| c.r().is_handshaking());
        if !handshaking && !x.handshake_done {
            // End of handshake: session, events (as in TLS).
            x.handshake(func);
        }
        if want == Want::Handshake && !handshaking {
            x.last_error = ERROR_NONE;
            break 1;
        }
        drop(x);
        // 4. Read one CRYPTO record (no borrow).
        let mut ptr: *const c_uchar = core::ptr::null();
        let mut n = 0usize;
        // SAFETY: application callback; writable local outputs.
        let r = unsafe { (cbs.recv)(p, &raw mut ptr, &raw mut n, cbs.arg) };
        let record = if r == 0 {
            None
        } else if n == 0 {
            Some(Vec::new())
        } else {
            // SAFETY: the application lends `n` readable bytes at `ptr` until
            // `crypto_release_rcd` (contract); copied immediately.
            unsafe { ffi::bytes(ptr, n) }.map(<[u8]>::to_vec)
        };
        let released = n == 0 || {
            // SAFETY: application callback; end of the loan.
            unsafe { (cbs.release)(p, n, cbs.arg) != 0 }
        };
        // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(mut x) = (unsafe { ssl_mut(p) }) else {
            break -1;
        };
        match record {
            Some(d) if released && !d.is_empty() => x.quic_feed(&d, func),
            Some(d) if released && d.is_empty() => {
                x.last_error = ERROR_WANT_READ;
                break -1;
            }
            _ => {
                raise_ssl(reason::CALLBACK_FAILED, func, None);
                x.quic_fail(None, func);
                if let Some(q) = x.quic.as_deref_mut() {
                    q.queue.clear();
                }
                break -1;
            }
        }
    };
    // SAFETY: contract forwarded (state released).
    unsafe { fire_events(p) };
    r
}

/// Server parameters set by the application in `got_transport_params`
/// (or beforehand).
struct Responder {
    /// `SSL *` (address).
    ssl: usize,
    /// `got_transport_params` callback.
    cb: ParamsCb,
    /// Argument (address).
    arg: usize,
}

impl TransportParametersResponder for Responder {
    fn respond(&self, client: &[u8]) -> Result<Vec<u8>, Error> {
        let p = self.ssl as *mut Ssl;
        // SAFETY: application callback with its argument (`SSL_set_quic_tls_cbs`
        // contract); `client` readable over its length.
        let r = unsafe { (self.cb)(p, client.as_ptr(), client.len(), self.arg as *mut c_void) };
        if r == 0 {
            return Err(Error::internal("got_transport_params refused"));
        }
        // SAFETY: connection alive during its handshake; shared state only
        // (the operations state is borrowed).
        let o = unsafe { outer(p) }.ok_or(Error::internal("missing connection"))?;
        o.sh.quic_params
            .borrow()
            .clone()
            .ok_or(Error::internal("server transport parameters missing"))
    }
}

/// Server responder (`got_transport_params` callback).
pub(super) fn responder(x: &Inner) -> Option<Box<dyn TransportParametersResponder>> {
    let cbs = x.quic_cbs()?;
    Some(Box::new(Responder {
        ssl: x.owner as usize,
        cb: cbs.params,
        arg: cbs.arg as usize,
    }))
}

/// Restores the real type `T` (function pointer) of an `OSSL_DISPATCH`
/// function.
///
/// # Safety
///
/// `f` really is a function of type `T`.
unsafe fn cast<T: Copy>(f: unsafe extern "C" fn()) -> T {
    const { assert!(size_of::<T>() == size_of::<unsafe extern "C" fn()>()) };
    // SAFETY: equal sizes (checked at compile time); real type of `f`
    // guaranteed by the caller.
    unsafe { core::mem::transmute_copy::<unsafe extern "C" fn(), T>(&f) }
}

/// Reads the callback array.
///
/// # Safety
///
/// `qtdis`: `OSSL_DISPATCH` array terminated by a zero identifier.
unsafe fn parse(qtdis: *const OsslDispatch, arg: *mut c_void) -> Option<Callbacks> {
    let (mut send, mut recv, mut release, mut secret, mut params, mut alert) =
        (None, None, None, None, None, None);
    for i in 0..MAX_DISPATCH {
        let e = qtdis.wrapping_add(i);
        // SAFETY: array readable up to its terminator (contract), bounded
        // walk; unaligned read.
        let d = unsafe { e.read_unaligned() };
        if d.function_id == 0 {
            break;
        }
        let f = d.function?;
        // SAFETY (six conversions): the identifier fixes the function's real
        // type (`OSSL_DISPATCH` contract, `core_dispatch.h`).
        match d.function_id {
            // SAFETY: (a)–(c) the pointer arguments come unchanged from this
            // function's caller: its `# Safety` contract (pointers null or
            // valid for their lengths, exclusive access for the call) covers
            // that of `cast`.
            CRYPTO_SEND => send = Some(unsafe { cast::<SendCb>(f) }),
            // SAFETY: (a)–(c) the pointer arguments come unchanged from this
            // function's caller: its `# Safety` contract (pointers null or
            // valid for their lengths, exclusive access for the call) covers
            // that of `cast`.
            CRYPTO_RECV_RCD => recv = Some(unsafe { cast::<RecvCb>(f) }),
            // SAFETY: (a)–(c) the pointer arguments come unchanged from this
            // function's caller: its `# Safety` contract (pointers null or
            // valid for their lengths, exclusive access for the call) covers
            // that of `cast`.
            CRYPTO_RELEASE_RCD => release = Some(unsafe { cast::<ReleaseCb>(f) }),
            // SAFETY: (a)–(c) the pointer arguments come unchanged from this
            // function's caller: its `# Safety` contract (pointers null or
            // valid for their lengths, exclusive access for the call) covers
            // that of `cast`.
            YIELD_SECRET => secret = Some(unsafe { cast::<SecretCb>(f) }),
            // SAFETY: (a)–(c) the pointer arguments come unchanged from this
            // function's caller: its `# Safety` contract (pointers null or
            // valid for their lengths, exclusive access for the call) covers
            // that of `cast`.
            GOT_TRANSPORT_PARAMS => params = Some(unsafe { cast::<ParamsCb>(f) }),
            // SAFETY: (a)–(c) the pointer arguments come unchanged from this
            // function's caller: its `# Safety` contract (pointers null or
            // valid for their lengths, exclusive access for the call) covers
            // that of `cast`.
            ALERT => alert = Some(unsafe { cast::<AlertCb>(f) }),
            _ => {}
        }
    }
    Some(Callbacks {
        send: send?,
        recv: recv?,
        release: release?,
        secret: secret?,
        params: params?,
        alert: alert?,
        arg,
    })
}

/// `SSL_set_quic_tls_cbs`: replaces the record layer with the application's
/// QUIC stack (before the handshake; all six callbacks are required). Sets
/// the minimum version to TLS 1.3.
///
/// # Safety
///
/// `s`: null or a valid connection; `qtdis`: null or a terminated
/// `OSSL_DISPATCH` array whose functions stay valid with `arg` for the
/// connection's lifetime.
#[unsafe(export_name = "opentls_libssl_SSL_set_quic_tls_cbs")]
pub unsafe extern "C" fn SSL_set_quic_tls_cbs(
    s: *mut Ssl,
    qtdis: *const OsslDispatch,
    arg: *mut c_void,
) -> c_int {
    ffi::guard(0, || {
        if qtdis.is_null() {
            raise_ssl(
                crate::err::reason::PASSED_NULL_PARAMETER,
                c"SSL_set_quic_tls_cbs",
                None,
            );
            return 0;
        }
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(mut x) = (unsafe { ssl_mut(s) }) else {
            return 0;
        };
        if x.conn.is_some() {
            raise_ssl(
                crate::err::reason::PASSED_INVALID_ARGUMENT,
                c"SSL_set_quic_tls_cbs",
                Some("handshake already started"),
            );
            return 0;
        }
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `parse`.
        let Some(cbs) = (unsafe { parse(qtdis, arg) }) else {
            raise_ssl(
                crate::err::reason::PASSED_INVALID_ARGUMENT,
                c"SSL_set_quic_tls_cbs",
                Some("missing QUIC callback"),
            );
            return 0;
        };
        x.quic = Some(Box::new(QuicState {
            cbs,
            early: false,
            read_level: Level::Initial,
            queue: VecDeque::new(),
            params_given: false,
            failed: false,
        }));
        x.s.min = TLS1_3_VERSION;
        1
    })
}

/// `SSL_set_quic_tls_transport_params`: local transport parameters (copied;
/// at most 4096 bytes). Usable from the `got_transport_params` callback
/// (server).
///
/// # Safety
///
/// `s`: null or a valid connection; `params` readable for `len` bytes.
#[unsafe(export_name = "opentls_libssl_SSL_set_quic_tls_transport_params")]
pub unsafe extern "C" fn SSL_set_quic_tls_transport_params(
    s: *mut Ssl,
    params: *const c_uchar,
    len: usize,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: contract forwarded (shared state: accessible during a
        // callback).
        let Some(o) = (unsafe { outer(s) }) else {
            return 0;
        };
        if len > MAX_TRANSPORT_PARAMETERS_LEN {
            raise_ssl(
                crate::err::reason::PASSED_INVALID_ARGUMENT,
                c"SSL_set_quic_tls_transport_params",
                Some("transport parameters too long"),
            );
            return 0;
        }
        // SAFETY: (a) `ffi::bytes` refuses a null `params` with a non-zero
        // length, alignment 1; (b) `params` readable over `len` bytes (C
        // contract); (c) read only, not modified during the call.
        let Some(v) = (unsafe { ffi::bytes(params, len) }) else {
            raise_ssl(
                crate::err::reason::PASSED_NULL_PARAMETER,
                c"SSL_set_quic_tls_transport_params",
                None,
            );
            return 0;
        };
        *o.sh.quic_params.borrow_mut() = Some(v.to_vec());
        1
    })
}

/// `SSL_set_quic_tls_early_data_enabled`: 0-RTT (server: tickets with
/// 0xffffffff bytes, context anti-replay; client: only with a session set
/// that allows it, like OpenSSL).
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_set_quic_tls_early_data_enabled")]
pub unsafe extern "C" fn SSL_set_quic_tls_early_data_enabled(s: *mut Ssl, enabled: c_int) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(o) = (unsafe { outer(s) }) else {
            return 0;
        };
        let role = o.sh.role.get();
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(mut x) = (unsafe { ssl_mut(s) }) else {
            return 0;
        };
        if x.conn.is_some() {
            return 0;
        }
        let allowed = enabled == 0
            || role == Role::Server
            || x.session_in
                .as_ref()
                .is_some_and(|(sess, _)| sess.max_early_data() == u32::MAX);
        match x.quic.as_deref_mut() {
            Some(q) if allowed => {
                q.early = enabled != 0;
                1
            }
            _ => 0,
        }
    })
}

/// `SSL_get_early_data_status`.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_get_early_data_status")]
pub unsafe extern "C" fn SSL_get_early_data_status(s: *const Ssl) -> c_int {
    crate::ffi::guard(0, || {
        use tls_proto::EarlyDataStatus;
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let status = unsafe { ssl_ref(s) }.and_then(|x| {
            x.conn
                .as_ref()
                .map(|c| on_conn!(c, |y| y.early_data_status()))
        });
        match status {
            Some(EarlyDataStatus::Accepted) => EARLY_DATA_ACCEPTED,
            Some(EarlyDataStatus::Rejected) => EARLY_DATA_REJECTED,
            _ => EARLY_DATA_NOT_SENT,
        }
    })
}
