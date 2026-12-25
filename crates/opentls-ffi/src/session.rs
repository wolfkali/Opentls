//! Resumable sessions (`otls_session`, `opentls::Session`;
//! `docs/specs/opentls-ffi.md` §10.3): taken from a client connection
//! after its handshake (TLS, blocking stream, DTLS, QUIC-TLS), given back
//! to a new connection of the same kind to resume.
//!
//! A session holds the resumption secret (wiped when freed, never
//! serialised: the native API offers no byte form) and is **single use**:
//! a `*_resume` call spends it, whether the new connection is created or
//! not, once every other argument has been checked. A spent session can
//! only be freed; any other use is `OTLS_ERR_INVALID_INPUT`.

use crate::buffer::OtlsBuffer;
use crate::config::OtlsClientConfig;
use crate::conn::OtlsConnection;
use crate::dtls::{OtlsDtlsConnection, Side as DtlsSide, wrap};
use crate::error::Failure;
use crate::ffi::{self, Out, c_bool, out_handle, out_value};
use crate::quic::{OtlsQuicTls, Side as QuicSide};
use crate::stream::{BorrowedFdIo, OtlsStream};
use core::ffi::{c_char, c_int};
use opentls::{
    ClientConnection, Connection, DtlsClientConnection, QuicTlsClient, Session, TlsStream,
};
use std::collections::VecDeque;
use std::time::Instant;

/// Opaque `otls_session`: a session, or nothing once spent.
#[derive(Debug)]
pub struct OtlsSession {
    /// The session, until a resumption spends it.
    inner: Option<Session>,
}

/// The live session of a handle (refused once spent).
fn live(s: &OtlsSession) -> Result<&Session, Failure> {
    s.inner
        .as_ref()
        .ok_or_else(|| Failure::invalid("session", "session already used"))
}

/// Checks that `session` is a live handle (before any work is done).
///
/// # Safety
///
/// `session` NULL or a live session, not used concurrently.
unsafe fn check<'a>(session: *mut OtlsSession) -> Result<&'a mut OtlsSession, Failure> {
    // SAFETY: contract passed on.
    let s = unsafe { ffi::handle_mut(session, "session") }?;
    live(s)?;
    Ok(s)
}

/// Spends the session of a checked handle.
fn spend(s: &mut OtlsSession) -> Result<Session, Failure> {
    s.inner
        .take()
        .ok_or_else(|| Failure::invalid("session", "session already used"))
}

/// Moves `fresh` into `queue` and pops the oldest session into `*out`
/// (NULL when none).
///
/// # Safety
///
/// `out` writable for one pointer.
unsafe fn pop(
    queue: &mut VecDeque<Session>,
    fresh: Vec<Session>,
    out: Out<*mut OtlsSession>,
) -> Result<(), Failure> {
    queue.extend(fresh);
    let s = queue.pop_front().map_or(core::ptr::null_mut(), |inner| {
        ffi::into_raw(OtlsSession { inner: Some(inner) })
    });
    // SAFETY: `out` writable for one pointer (contract).
    unsafe { out.set(s) };
    Ok(())
}

/// Server name the session was established with.
///
/// # Safety
///
/// `session` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_session_server_name(
    session: *const OtlsSession,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `session` NULL (refused) or live, read only (contract).
        let s = unsafe { ffi::handle(session, "session") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_handle(out, || {
                Ok(OtlsBuffer::new(live(s)?.server_name().as_bytes()))
            })
        }
    })
}

/// `*out` = 1 while the session is within its lifetime, else 0.
///
/// # Safety
///
/// `session` NULL or live; `out` writable for one `int`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_session_is_valid(
    session: *const OtlsSession,
    out: *mut c_int,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `session` NULL (refused) or live, read only (contract).
        let s = unsafe { ffi::handle(session, "session") }?;
        // SAFETY: `out` writable for one `int` (contract).
        unsafe { out_value(out, || Ok(c_bool(live(s)?.is_valid()))) }
    })
}

/// QUIC sessions: the server's transport parameters remembered for 0-RTT
/// (RFC 9000 §7.4.1); `*out` = NULL for TLS and DTLS sessions.
///
/// # Safety
///
/// `session` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_session_quic_transport_parameters(
    session: *const OtlsSession,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `session` NULL (refused) or live, read only (contract).
        let s = unsafe { ffi::handle(session, "session") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_value(out, || {
                Ok(live(s)?
                    .quic_transport_parameters()
                    .map_or(core::ptr::null_mut(), |p| ffi::into_raw(OtlsBuffer::new(p))))
            })
        }
    })
}

/// Frees `session` (its secret is wiped); nothing if NULL.
///
/// # Safety
///
/// `session` NULL or a session of this library, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_session_free(session: *mut OtlsSession) {
    ffi::guard((), || {
        // SAFETY: NULL or a live handle given up by the caller (contract).
        unsafe { ffi::free(session) }
    });
}

/// Oldest session received by a client connection and not taken yet, or
/// `*out` = NULL when none (server connections: always NULL). TLS 1.3
/// tickets arrive after the handshake: process the server's data first.
///
/// # Safety
///
/// `c` NULL or live, exclusive; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_connection_take_session(
    c: *mut OtlsConnection,
    out: *mut *mut OtlsSession,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: `c` NULL (refused) or live, exclusive (contract).
        let c = unsafe { ffi::handle_mut(c, "conn") }?;
        let fresh = match &mut c.inner {
            Connection::Client(cc) => cc.take_sessions(),
            Connection::Server(_) => Vec::new(),
        };
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { pop(&mut c.sessions, fresh, out) }
    })
}

/// New client connection to `server_name` offering to resume `session`
/// (spent by the call, see the module documentation).
///
/// # Safety
///
/// `config` NULL or live; `server_name` a NUL-terminated string;
/// `session` NULL or live, exclusive; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_client_connection_resume(
    config: *const OtlsClientConfig,
    server_name: *const c_char,
    session: *mut OtlsSession,
    out: *mut *mut OtlsConnection,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: `config` NULL (refused) or live, read only (contract).
        let config = unsafe { ffi::handle(config, "config") }?;
        // SAFETY: `server_name` NULL (refused) or a C string, bounded.
        let name = unsafe { ffi::cstr(server_name, "server_name") }?;
        // SAFETY: `session` contract passed on.
        let s = unsafe { check(session) }?;
        let c = ClientConnection::resume(&config.inner, name, spend(s)?)?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out.set_handle(OtlsConnection {
                inner: Connection::Client(c),
                sessions: VecDeque::new(),
            });
        }
        Ok(())
    })
}

/// As `otls_stream_connect_fd`, offering to resume `session` (spent by the
/// call).
///
/// # Safety
///
/// As `otls_stream_connect_fd`; `session` NULL or live, exclusive.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_stream_connect_fd_resume(
    config: *const OtlsClientConfig,
    server_name: *const c_char,
    fd: c_int,
    session: *mut OtlsSession,
    out: *mut *mut OtlsStream,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: `config` NULL (refused) or live, read only (contract).
        let config = unsafe { ffi::handle(config, "config") }?;
        // SAFETY: `server_name` NULL (refused) or a C string, bounded.
        let name = unsafe { ffi::cstr(server_name, "server_name") }?;
        // SAFETY: `session` contract passed on.
        let s = unsafe { check(session) }?;
        // SAFETY: `fd` open until `otls_stream_free` (contract).
        let io = unsafe { BorrowedFdIo::new(fd) }?;
        let inner = TlsStream::connect_with_session(&config.inner, name, spend(s)?, io)?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out.set_handle(OtlsStream {
                inner,
                sessions: VecDeque::new(),
            });
        }
        Ok(())
    })
}

/// Oldest session received by a client stream, or `*out` = NULL (TLS 1.3
/// tickets arrive with the first data read).
///
/// # Safety
///
/// `s` NULL or live, exclusive; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_stream_take_session(
    s: *mut OtlsStream,
    out: *mut *mut OtlsSession,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: `s` NULL (refused) or live, exclusive (contract).
        let s = unsafe { ffi::handle_mut(s, "stream") }?;
        let fresh = s.inner.take_sessions();
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { pop(&mut s.sessions, fresh, out) }
    })
}

/// DTLS 1.3 client offering to resume `session` (from an earlier DTLS
/// connection; spent by the call); time origin = now.
///
/// # Safety
///
/// `config` NULL or live; `server_name` a NUL-terminated string;
/// `session` NULL or live, exclusive; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_dtls_client_connection_resume(
    config: *const OtlsClientConfig,
    server_name: *const c_char,
    session: *mut OtlsSession,
    out: *mut *mut OtlsDtlsConnection,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: `config` NULL (refused) or live, read only (contract).
        let config = unsafe { ffi::handle(config, "config") }?;
        // SAFETY: `server_name` NULL (refused) or a C string, bounded.
        let name = unsafe { ffi::cstr(server_name, "server_name") }?;
        // SAFETY: `session` contract passed on.
        let s = unsafe { check(session) }?;
        let origin = Instant::now();
        let c = DtlsClientConnection::resume(&config.inner, name, spend(s)?, origin)?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out.set_handle(wrap(DtlsSide::Client(Box::new(c)), origin)) };
        Ok(())
    })
}

/// Oldest session received by a DTLS client, or `*out` = NULL (server
/// connections: always NULL).
///
/// # Safety
///
/// `c` NULL or live, exclusive; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_dtls_connection_take_session(
    c: *mut OtlsDtlsConnection,
    out: *mut *mut OtlsSession,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: `c` NULL (refused) or live, exclusive (contract).
        let c = unsafe { ffi::handle_mut(c, "conn") }?;
        let fresh = match &mut c.side {
            DtlsSide::Client(cc) => cc.take_sessions(),
            DtlsSide::Server(_) => Vec::new(),
        };
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { pop(&mut c.sessions, fresh, out) }
    })
}

/// QUIC client endpoint offering to resume `session` (from an earlier
/// QUIC connection; spent by the call). With a configuration that enables
/// early data and a session that allows it, 0-RTT is offered: its secret
/// is `otls_quic_tls_keys(q, OTLS_LEVEL_ZERO_RTT, ...)`.
///
/// # Safety
///
/// `config` NULL or live; `server_name` a NUL-terminated string;
/// `transport_parameters` readable over `len` bytes; `session` NULL or
/// live, exclusive; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_quic_tls_client_resume(
    config: *const OtlsClientConfig,
    server_name: *const c_char,
    transport_parameters: *const u8,
    len: usize,
    session: *mut OtlsSession,
    out: *mut *mut OtlsQuicTls,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: `config` NULL (refused) or live, read only (contract).
        let config = unsafe { ffi::handle(config, "config") }?;
        // SAFETY: `server_name` NULL (refused) or a C string, bounded.
        let name = unsafe { ffi::cstr(server_name, "server_name") }?;
        // SAFETY: `transport_parameters` readable over `len` bytes.
        let tp = unsafe { ffi::bytes(transport_parameters, len, "transport_parameters") }?;
        // SAFETY: `session` contract passed on.
        let s = unsafe { check(session) }?;
        let c = QuicTlsClient::resume(&config.inner, name, tp, spend(s)?)?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out.set_handle(OtlsQuicTls {
                side: QuicSide::Client(c),
                sessions: VecDeque::new(),
            });
        }
        Ok(())
    })
}

/// Oldest session received by a QUIC client (at the 1-RTT level, after the
/// handshake), or `*out` = NULL (server endpoints: always NULL).
///
/// # Safety
///
/// `q` NULL or live, exclusive; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_quic_tls_take_session(
    q: *mut OtlsQuicTls,
    out: *mut *mut OtlsSession,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: `q` NULL (refused) or live, exclusive (contract).
        let q = unsafe { ffi::handle_mut(q, "quic") }?;
        let fresh = match &mut q.side {
            QuicSide::Client(c) => c.take_sessions(),
            QuicSide::Server(_) => Vec::new(),
        };
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { pop(&mut q.sessions, fresh, out) }
    })
}

#[cfg(test)]
#[allow(
    clippy::undocumented_unsafe_blocks,
    clippy::multiple_unsafe_ops_per_block,
    clippy::unwrap_used
)]
mod tests {
    use super::*;
    use crate::error;

    #[test]
    fn spent_and_null_sessions_are_refused() {
        let spent = ffi::into_raw(OtlsSession { inner: None });
        unsafe {
            let mut b = core::ptr::null_mut();
            assert_eq!(
                otls_session_server_name(spent, &raw mut b),
                error::INVALID_INPUT
            );
            assert!(b.is_null());
            let mut v = 7;
            assert_eq!(
                otls_session_is_valid(spent, &raw mut v),
                error::INVALID_INPUT
            );
            assert_eq!(v, 7);
            assert_eq!(
                otls_session_is_valid(core::ptr::null(), &raw mut v),
                error::NULL_POINTER
            );
            let mut c = core::ptr::null_mut();
            assert_eq!(
                otls_client_connection_resume(
                    core::ptr::null(),
                    c"example.org".as_ptr(),
                    spent,
                    &raw mut c
                ),
                error::NULL_POINTER
            );
            otls_session_free(spent);
            otls_session_free(core::ptr::null_mut());
        }
    }
}
