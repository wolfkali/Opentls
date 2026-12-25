//! I/O-free DTLS connections (`otls_dtls_connection`, `opentls-api.md`
//! §6.3 item 24, `docs/specs/opentls-ffi.md` §10.1). The application moves
//! the datagrams and drives the retransmission timer.
//!
//! **Time.** Each connection records a monotonic origin (`Instant`) when it
//! is created; every `now_ms` argument and every timeout is a number of
//! milliseconds since that origin (`uint64_t`), taken from the
//! application's own monotonic clock (for example `CLOCK_MONOTONIC` minus
//! the value read just before creating the connection). A `now_ms` beyond
//! the representable range is `OTLS_ERR_INVALID_INPUT`.

use crate::buffer::OtlsBuffer;
use crate::config::{OtlsClientConfig, OtlsServerConfig};
use crate::error::Failure;
use crate::ffi::{self, Out, c_bool, out_handle, out_value};
use crate::info::OtlsConnectionInfo;
use core::ffi::{c_char, c_int};
use opentls::{DtlsClientConnection, DtlsServerConnection};
use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// Either side.
pub(crate) enum Side {
    /// Client side (boxed, as the server side: both are large).
    Client(Box<DtlsClientConnection>),
    /// Server side.
    Server(Box<DtlsServerConnection>),
}

/// Forwards a call to the side held by a [`Side`].
macro_rules! either {
    ($side:expr, $c:ident => $e:expr) => {
        match $side {
            Side::Client($c) => $e,
            Side::Server($c) => $e,
        }
    };
}

/// Opaque `otls_dtls_connection`.
pub struct OtlsDtlsConnection {
    /// Connection of the native API.
    pub(crate) side: Side,
    /// Time origin of the `now_ms` values.
    pub(crate) origin: Instant,
    /// Datagrams produced but not taken yet.
    pending: VecDeque<Vec<u8>>,
    /// Sessions received and not taken yet (client side).
    pub(crate) sessions: VecDeque<opentls::Session>,
}

impl core::fmt::Debug for OtlsDtlsConnection {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OtlsDtlsConnection").finish_non_exhaustive()
    }
}

impl OtlsDtlsConnection {
    /// Instant of `now_ms` milliseconds after the origin.
    pub(crate) fn at(&self, now_ms: u64) -> Result<Instant, Failure> {
        self.origin
            .checked_add(Duration::from_millis(now_ms))
            .ok_or_else(|| Failure::invalid("now_ms", "out of range"))
    }

    /// Milliseconds from the origin to `t` (0 if before), saturated.
    fn ms(&self, t: Instant) -> u64 {
        u64::try_from(t.saturating_duration_since(self.origin).as_millis()).unwrap_or(u64::MAX)
    }
}

/// Wraps a new connection.
pub(crate) fn wrap(side: Side, origin: Instant) -> OtlsDtlsConnection {
    OtlsDtlsConnection {
        side,
        origin,
        pending: VecDeque::new(),
        sessions: VecDeque::new(),
    }
}

/// New DTLS 1.3 client connection to `server_name`; its time origin is
/// now (`now_ms` = 0).
///
/// # Safety
///
/// `config` NULL or live; `server_name` a NUL-terminated string; `out`
/// writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_dtls_client_connection_new(
    config: *const OtlsClientConfig,
    server_name: *const c_char,
    out: *mut *mut OtlsDtlsConnection,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `config` NULL (refused) or live, read only (contract).
        let config = unsafe { ffi::handle(config, "config") }?;
        // SAFETY: `server_name` NULL (refused) or a C string, bounded.
        let name = unsafe { ffi::cstr(server_name, "server_name") }?;
        let origin = Instant::now();
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_handle(out, || {
                let c = DtlsClientConnection::new(&config.inner, name, origin)?;
                Ok(wrap(Side::Client(Box::new(c)), origin))
            })
        }
    })
}

/// New hardened DTLS 1.2 client connection (the configuration must allow
/// `OTLS_VERSIONS_TLS13_AND_HARDENED_TLS12`, otherwise `OTLS_ERR_CONFIG`).
///
/// # Safety
///
/// As `otls_dtls_client_connection_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_dtls_client_connection_new_hardened_dtls12(
    config: *const OtlsClientConfig,
    server_name: *const c_char,
    out: *mut *mut OtlsDtlsConnection,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `config` NULL (refused) or live, read only (contract).
        let config = unsafe { ffi::handle(config, "config") }?;
        // SAFETY: `server_name` NULL (refused) or a C string, bounded.
        let name = unsafe { ffi::cstr(server_name, "server_name") }?;
        let origin = Instant::now();
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_handle(out, || {
                let c = DtlsClientConnection::new_hardened_dtls12(&config.inner, name, origin)?;
                Ok(wrap(Side::Client(Box::new(c)), origin))
            })
        }
    })
}

/// New DTLS server connection (version chosen from the first
/// `ClientHello`, cookie always demanded); its time origin is now.
///
/// # Safety
///
/// `config` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_dtls_server_connection_new(
    config: *const OtlsServerConfig,
    out: *mut *mut OtlsDtlsConnection,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `config` NULL (refused) or live, read only (contract).
        let config = unsafe { ffi::handle(config, "config") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_handle(out, || {
                Ok(wrap(
                    Side::Server(Box::new(DtlsServerConnection::new(&config.inner))),
                    Instant::now(),
                ))
            })
        }
    })
}

/// Exclusive access to a DTLS handle.
///
/// # Safety
///
/// `c` NULL or live, not used concurrently.
unsafe fn dtls_mut<'a>(c: *mut OtlsDtlsConnection) -> Result<&'a mut OtlsDtlsConnection, Failure> {
    // SAFETY: contract passed on.
    unsafe { ffi::handle_mut(c, "conn") }
}

/// Shared access to a DTLS handle.
///
/// # Safety
///
/// `c` NULL or live, not written concurrently.
unsafe fn dtls<'a>(c: *const OtlsDtlsConnection) -> Result<&'a OtlsDtlsConnection, Failure> {
    // SAFETY: contract passed on.
    unsafe { ffi::handle(c, "conn") }
}

/// Processes one datagram received at `now_ms`.
///
/// # Safety
///
/// `c` NULL or live, exclusive; `data` readable over `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_dtls_connection_read_datagram(
    c: *mut OtlsDtlsConnection,
    now_ms: u64,
    data: *const u8,
    len: usize,
) -> c_int {
    ffi::call(|| {
        // SAFETY: contract passed on.
        let c = unsafe { dtls_mut(c) }?;
        // SAFETY: `data` readable over `len` bytes (contract).
        let data = unsafe { ffi::bytes(data, len, "data") }?;
        let now = c.at(now_ms)?;
        either!(&mut c.side, s => s.read_datagram(now, data))?;
        Ok(())
    })
}

/// Next datagram to send at `now_ms`, or `*out` = NULL when none is
/// pending. Call until NULL.
///
/// # Safety
///
/// `c` NULL or live, exclusive; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_dtls_connection_take_datagram(
    c: *mut OtlsDtlsConnection,
    now_ms: u64,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: contract passed on.
        let c = unsafe { dtls_mut(c) }?;
        if c.pending.is_empty() {
            let now = c.at(now_ms)?;
            let new = either!(&mut c.side, s => s.take_datagrams(now));
            c.pending.extend(new);
        }
        let d = c.pending.pop_front().map_or(core::ptr::null_mut(), |d| {
            ffi::into_raw(OtlsBuffer::from_vec(d))
        });
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out.set(d) };
        Ok(())
    })
}

/// Handles the retransmission timer at `now_ms` (call when
/// `otls_dtls_connection_next_timeout` is reached).
///
/// # Safety
///
/// `c` NULL or live, exclusive.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_dtls_connection_handle_timeout(
    c: *mut OtlsDtlsConnection,
    now_ms: u64,
) -> c_int {
    ffi::call(|| {
        // SAFETY: contract passed on.
        let c = unsafe { dtls_mut(c) }?;
        let now = c.at(now_ms)?;
        either!(&mut c.side, s => s.handle_timeout(now))?;
        Ok(())
    })
}

/// Deadline of the retransmission timer: `*present` = 1 and `*out_ms` =
/// milliseconds since the origin, or `*present` = 0 when no timer runs.
///
/// # Safety
///
/// `c` NULL or live; `out_ms` writable for one `uint64_t`; `present`
/// writable for one `int`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_dtls_connection_next_timeout(
    c: *const OtlsDtlsConnection,
    out_ms: *mut u64,
    present: *mut c_int,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out_ms, "out_ms")?;
        let present = Out::new(present, "present")?;
        // SAFETY: contract passed on.
        let c = unsafe { dtls(c) }?;
        let t = either!(&c.side, s => s.next_timeout());
        // SAFETY: `out_ms` writable for one `uint64_t` (contract).
        unsafe { out.set(t.map_or(0, |t| c.ms(t))) };
        // SAFETY: `present` writable for one `int` (contract).
        unsafe { present.set(c_bool(t.is_some())) };
        Ok(())
    })
}

/// Encrypts application data (handshake finished); take the datagrams
/// with `otls_dtls_connection_take_datagram`.
///
/// # Safety
///
/// `c` NULL or live, exclusive; `data` readable over `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_dtls_connection_send(
    c: *mut OtlsDtlsConnection,
    data: *const u8,
    len: usize,
) -> c_int {
    ffi::call(|| {
        // SAFETY: contract passed on.
        let c = unsafe { dtls_mut(c) }?;
        // SAFETY: `data` readable over `len` bytes (contract).
        let data = unsafe { ffi::bytes(data, len, "data") }?;
        either!(&mut c.side, s => s.send(data))?;
        Ok(())
    })
}

/// Next received application datagram, or `*out` = NULL when none.
///
/// # Safety
///
/// `c` NULL or live, exclusive; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_dtls_connection_recv(
    c: *mut OtlsDtlsConnection,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: contract passed on.
        let c = unsafe { dtls_mut(c) }?;
        let d = either!(&mut c.side, s => s.recv()).map_or(core::ptr::null_mut(), |d| {
            ffi::into_raw(OtlsBuffer::from_vec(d))
        });
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out.set(d) };
        Ok(())
    })
}

/// Queues `close_notify`.
///
/// # Safety
///
/// `c` NULL or live, exclusive.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_dtls_connection_close(c: *mut OtlsDtlsConnection) -> c_int {
    ffi::call(|| {
        // SAFETY: contract passed on.
        let c = unsafe { dtls_mut(c) }?;
        either!(&mut c.side, s => s.close());
        Ok(())
    })
}

/// Declares a boolean getter of a DTLS connection.
macro_rules! dtls_flag {
    ($(#[$doc:meta])* $name:ident, $method:ident) => {
        $(#[$doc])*
        ///
        /// # Safety
        ///
        /// `c` NULL or live; `out` writable for one `int`.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(c: *const OtlsDtlsConnection, out: *mut c_int) -> c_int {
            ffi::call(|| {
                // SAFETY: contract passed on.
                let c = unsafe { dtls(c) }?;
                // SAFETY: `out` writable for one `int` (contract).
                unsafe { out_value(out, || Ok(c_bool(either!(&c.side, s => s.$method())))) }
            })
        }
    };
}

dtls_flag!(
    /// `*out` = 1 while the handshake is in progress.
    otls_dtls_connection_is_handshaking, is_handshaking
);
dtls_flag!(
    /// `*out` = 1 once the connection is established.
    otls_dtls_connection_is_established, is_established
);
dtls_flag!(
    /// `*out` = 1 once the connection is closed or failed.
    otls_dtls_connection_is_closed, is_closed
);
dtls_flag!(
    /// `*out` = 1 once the peer has sent `close_notify`.
    otls_dtls_connection_peer_has_closed, peer_has_closed
);

/// SNI host name sent by the client (empty if none); server connections
/// only.
///
/// # Safety
///
/// `c` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_dtls_connection_server_name(
    c: *const OtlsDtlsConnection,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: contract passed on.
        let c = unsafe { dtls(c) }?;
        let Side::Server(s) = &c.side else {
            return Err(Failure::invalid("conn", "server connections only"));
        };
        let name = s.server_name().unwrap_or_default().as_bytes();
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out_handle(out, || Ok(OtlsBuffer::new(name))) }
    })
}

/// Snapshot of the negotiated parameters.
///
/// # Safety
///
/// `c` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_dtls_connection_get_info(
    c: *const OtlsDtlsConnection,
    out: *mut *mut OtlsConnectionInfo,
) -> c_int {
    ffi::call(|| {
        // SAFETY: contract passed on.
        let c = unsafe { dtls(c) }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_handle(out, || {
                Ok(OtlsConnectionInfo::new(either!(&c.side, s => s.info())))
            })
        }
    })
}

/// Frees `c`; nothing if NULL.
///
/// # Safety
///
/// `c` NULL or a DTLS connection of this library, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_dtls_connection_free(c: *mut OtlsDtlsConnection) {
    ffi::guard((), || {
        // SAFETY: NULL or a live handle given up by the caller (contract).
        unsafe { ffi::free(c) }
    });
}
