//! I/O-free connections (`otls_connection`): one handle for either side,
//! translating to `opentls::ClientConnection` / `ServerConnection`
//! (`docs/specs/opentls-ffi.md` §8). The application moves the bytes:
//! `otls_connection_read_tls` / `otls_connection_process` for what it
//! received, `otls_connection_take_tls` for what it must send.

use crate::buffer::OtlsBuffer;
use crate::config::{OtlsClientConfig, OtlsServerConfig};
use crate::error::Failure;
use crate::ffi::{self, Out, c_bool};
use crate::info::OtlsConnectionInfo;
use core::ffi::{c_char, c_int};
use opentls::{ClientConnection, Connection, ServerConnection};
use std::collections::VecDeque;

/// Opaque `otls_connection`: client or server side.
#[derive(Debug)]
pub struct OtlsConnection {
    /// Connection of the native API.
    pub(crate) inner: Connection,
    /// Sessions received and not taken yet (client side).
    pub(crate) sessions: VecDeque<opentls::Session>,
}

/// Forwards a call to the side held by a [`Connection`].
macro_rules! either {
    ($conn:expr, $c:ident => $e:expr) => {
        match $conn {
            Connection::Client($c) => $e,
            Connection::Server($c) => $e,
        }
    };
}

/// New client connection to `server_name` (DNS name or IP address,
/// checked against the server certificate, RFC 9525). The configuration may
/// be freed afterwards.
///
/// # Safety
///
/// `config` NULL or live; `server_name` a NUL-terminated string; `out`
/// writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_client_connection_new(
    config: *const OtlsClientConfig,
    server_name: *const c_char,
    out: *mut *mut OtlsConnection,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: `config` NULL (refused) or live, read only (contract).
        let config = unsafe { ffi::handle(config, "config") }?;
        // SAFETY: `server_name` NULL (refused) or a C string, bounded.
        let name = unsafe { ffi::cstr(server_name, "server_name") }?;
        let c = ClientConnection::new(&config.inner, name)?;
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

/// New server connection. The configuration may be freed afterwards.
///
/// # Safety
///
/// `config` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_server_connection_new(
    config: *const OtlsServerConfig,
    out: *mut *mut OtlsConnection,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: `config` NULL (refused) or live, read only (contract).
        let config = unsafe { ffi::handle(config, "config") }?;
        let c = ServerConnection::new(&config.inner);
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out.set_handle(OtlsConnection {
                inner: Connection::Server(c),
                sessions: VecDeque::new(),
            });
        }
        Ok(())
    })
}

/// Exclusive access to a connection handle.
///
/// # Safety
///
/// `c` NULL or a live connection, not used concurrently.
unsafe fn conn_mut<'a>(c: *mut OtlsConnection) -> Result<&'a mut Connection, Failure> {
    // SAFETY: contract passed on.
    Ok(&mut unsafe { ffi::handle_mut(c, "conn") }?.inner)
}

/// Shared access to a connection handle.
///
/// # Safety
///
/// `c` NULL or a live connection, not written concurrently.
unsafe fn conn<'a>(c: *const OtlsConnection) -> Result<&'a Connection, Failure> {
    // SAFETY: contract passed on.
    Ok(&unsafe { ffi::handle(c, "conn") }?.inner)
}

/// Passes `len` bytes received from the peer; `*consumed` receives how many
/// were accepted (pass the rest again after `otls_connection_process`).
///
/// # Safety
///
/// `c` NULL or live, exclusive; `data` readable over `len` bytes;
/// `consumed` writable for one `size_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_connection_read_tls(
    c: *mut OtlsConnection,
    data: *const u8,
    len: usize,
    consumed: *mut usize,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(consumed, "consumed")?;
        // SAFETY: `c` contract passed on.
        let c = unsafe { conn_mut(c) }?;
        // SAFETY: `data` readable over `len` bytes (contract).
        let data = unsafe { ffi::bytes(data, len, "data") }?;
        let n = either!(c, c => c.read_tls(data));
        // SAFETY: `consumed` writable for one `size_t` (contract).
        unsafe { out.set(n) };
        Ok(())
    })
}

/// Processes the received bytes (handshake, decryption, alerts). On a fatal
/// error the matching alert is queued: send it with
/// `otls_connection_take_tls`.
///
/// # Safety
///
/// `c` NULL or live, exclusive.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_connection_process(c: *mut OtlsConnection) -> c_int {
    ffi::call(|| {
        // SAFETY: `c` contract passed on.
        let c = unsafe { conn_mut(c) }?;
        either!(c, c => c.process())?;
        Ok(())
    })
}

/// Removes the bytes to send to the peer into a new buffer (possibly
/// empty).
///
/// # Safety
///
/// `c` NULL or live, exclusive; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_connection_take_tls(
    c: *mut OtlsConnection,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: `c` contract passed on.
        let c = unsafe { conn_mut(c) }?;
        let data = either!(c, c => c.take_tls());
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out.set_handle(OtlsBuffer::from_vec(data)) };
        Ok(())
    })
}

/// Encrypts `len` bytes of application data (handshake finished); send the
/// result with `otls_connection_take_tls`.
///
/// # Safety
///
/// `c` NULL or live, exclusive; `data` readable over `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_connection_send(
    c: *mut OtlsConnection,
    data: *const u8,
    len: usize,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `c` contract passed on.
        let c = unsafe { conn_mut(c) }?;
        // SAFETY: `data` readable over `len` bytes (contract).
        let data = unsafe { ffi::bytes(data, len, "data") }?;
        either!(c, c => c.send(data))?;
        Ok(())
    })
}

/// Copies decrypted application data into `buf` (at most `cap` bytes);
/// `*read` receives the count (0: nothing pending).
///
/// # Safety
///
/// `c` NULL or live, exclusive; `buf` writable over `cap` bytes; `read`
/// writable for one `size_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_connection_recv(
    c: *mut OtlsConnection,
    buf: *mut u8,
    cap: usize,
    read: *mut usize,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(read, "read")?;
        // SAFETY: `c` contract passed on.
        let c = unsafe { conn_mut(c) }?;
        // SAFETY: `buf` writable over `cap` bytes, exclusive (contract).
        let buf = unsafe { ffi::bytes_mut(buf, cap, "buf") }?;
        let n = either!(c, c => c.recv(buf));
        // SAFETY: `read` writable for one `size_t` (contract).
        unsafe { out.set(n) };
        Ok(())
    })
}

/// Lends the next decrypted application data without copying it (at most
/// one record's worth, where it was decrypted): `*data` / `*len` (NULL and
/// 0 when nothing is pending). The bytes stay valid until the next call
/// that takes `c` non-const (for example `otls_connection_consume_plaintext`)
/// or `otls_connection_free`; release them with
/// `otls_connection_consume_plaintext`.
///
/// # Safety
///
/// `c` NULL or live, not written concurrently; `data` writable for one
/// pointer, `len` for one `size_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_connection_peek_plaintext(
    c: *const OtlsConnection,
    data: *mut *const u8,
    len: *mut usize,
) -> c_int {
    ffi::call(|| {
        let data = Out::new(data, "data")?;
        let len = Out::new(len, "len")?;
        // SAFETY: `c` contract passed on.
        let c = unsafe { conn(c) }?;
        let p = either!(c, c => c.peek_plaintext());
        let ptr = if p.is_empty() {
            core::ptr::null()
        } else {
            p.as_ptr()
        };
        // SAFETY: `data` writable for one pointer (contract).
        unsafe { data.set(ptr) };
        // SAFETY: `len` writable for one `size_t` (contract).
        unsafe { len.set(p.len()) };
        Ok(())
    })
}

/// Marks the first `n` bytes of decrypted application data as read (at
/// most what is pending); ends the loan of
/// `otls_connection_peek_plaintext`.
///
/// # Safety
///
/// `c` NULL or live, exclusive.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_connection_consume_plaintext(
    c: *mut OtlsConnection,
    n: usize,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `c` contract passed on.
        let c = unsafe { conn_mut(c) }?;
        either!(c, c => c.consume_plaintext(n));
        Ok(())
    })
}

/// Lends the free space of the connection's input buffer, for the
/// transport to receive into directly (the same as
/// `otls_connection_read_tls` without its copy): `*space` / `*len` (NULL
/// and 0 when unprocessed records fill the buffer: process them and read
/// the application data first). Write the received bytes at the start, then
/// call `otls_connection_commit_read` before any other call on `c`; the
/// space is invalid after any other call that takes `c` non-const.
///
/// # Safety
///
/// `c` NULL or live, exclusive; `space` writable for one pointer, `len`
/// for one `size_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_connection_read_buffer(
    c: *mut OtlsConnection,
    space: *mut *mut u8,
    len: *mut usize,
) -> c_int {
    ffi::call(|| {
        let space = Out::new(space, "space")?;
        let len = Out::new(len, "len")?;
        // SAFETY: `c` contract passed on.
        let c = unsafe { conn_mut(c) }?;
        let b = either!(c, c => c.tls_read_buffer());
        let ptr = if b.is_empty() {
            core::ptr::null_mut()
        } else {
            b.as_mut_ptr()
        };
        // SAFETY: `space` writable for one pointer (contract).
        unsafe { space.set(ptr) };
        // SAFETY: `len` writable for one `size_t` (contract).
        unsafe { len.set(b.len()) };
        Ok(())
    })
}

/// Records that the first `n` bytes of the space lent by
/// `otls_connection_read_buffer` hold received bytes (bounded by its
/// length); then call `otls_connection_process`.
///
/// # Safety
///
/// `c` NULL or live, exclusive.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_connection_commit_read(c: *mut OtlsConnection, n: usize) -> c_int {
    ffi::call(|| {
        // SAFETY: `c` contract passed on.
        let c = unsafe { conn_mut(c) }?;
        either!(c, c => c.commit_tls_read(n));
        Ok(())
    })
}

/// Queues `close_notify` (send it with `otls_connection_take_tls`).
///
/// # Safety
///
/// `c` NULL or live, exclusive.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_connection_close(c: *mut OtlsConnection) -> c_int {
    ffi::call(|| {
        // SAFETY: `c` contract passed on.
        let c = unsafe { conn_mut(c) }?;
        either!(c, c => c.close())?;
        Ok(())
    })
}

/// Writes `f(conn)` into `*out`.
///
/// # Safety
///
/// `c` NULL or live, not written concurrently; `out` writable for one `T`.
unsafe fn get<T>(
    c: *const OtlsConnection,
    out: *mut T,
    f: impl FnOnce(&Connection) -> Result<T, Failure>,
) -> Result<(), Failure> {
    let out = Out::new(out, "out")?;
    // SAFETY: `c` contract passed on.
    let c = unsafe { conn(c) }?;
    let v = f(c)?;
    // SAFETY: `out` writable for one `T` (contract).
    unsafe { out.set(v) };
    Ok(())
}

/// `*out` = 1 while the handshake is in progress, else 0.
///
/// # Safety
///
/// `c` NULL or live; `out` writable for one `int`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_connection_is_handshaking(
    c: *const OtlsConnection,
    out: *mut c_int,
) -> c_int {
    ffi::call(|| {
        // SAFETY: contract passed on.
        unsafe { get(c, out, |c| Ok(c_bool(c.is_handshaking()))) }
    })
}

/// `*out` = 1 when bytes wait to be sent to the peer, else 0.
///
/// # Safety
///
/// `c` NULL or live; `out` writable for one `int`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_connection_wants_write(
    c: *const OtlsConnection,
    out: *mut c_int,
) -> c_int {
    ffi::call(|| {
        // SAFETY: contract passed on.
        unsafe { get(c, out, |c| Ok(c_bool(either!(c, c => c.wants_write())))) }
    })
}

/// `*out` = number of decrypted bytes not read yet.
///
/// # Safety
///
/// `c` NULL or live; `out` writable for one `size_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_connection_pending_plaintext(
    c: *const OtlsConnection,
    out: *mut usize,
) -> c_int {
    ffi::call(|| {
        // SAFETY: contract passed on.
        unsafe { get(c, out, |c| Ok(either!(c, c => c.pending_plaintext()))) }
    })
}

/// `*out` = 1 once the peer has sent `close_notify`, else 0.
///
/// # Safety
///
/// `c` NULL or live; `out` writable for one `int`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_connection_peer_has_closed(
    c: *const OtlsConnection,
    out: *mut c_int,
) -> c_int {
    ffi::call(|| {
        // SAFETY: contract passed on.
        unsafe { get(c, out, |c| Ok(c_bool(either!(c, c => c.peer_has_closed())))) }
    })
}

/// Host name sent by the client (SNI) in a new buffer, empty if none.
/// Server connections only (`OTLS_ERR_INVALID_INPUT` otherwise).
///
/// # Safety
///
/// `c` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_connection_server_name(
    c: *const OtlsConnection,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: contract passed on.
        unsafe {
            get(c, out, |c| match c {
                Connection::Server(s) => {
                    let name = s.server_name().unwrap_or_default();
                    Ok(ffi::into_raw(OtlsBuffer::new(name.as_bytes())))
                }
                Connection::Client(_) => Err(Failure::invalid("conn", "server connections only")),
            })
        }
    })
}

/// Snapshot of the negotiated parameters (`otls_connection_info`, freed by
/// `otls_connection_info_free`); before the end of the handshake it holds
/// what is known so far.
///
/// # Safety
///
/// `c` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_connection_get_info(
    c: *const OtlsConnection,
    out: *mut *mut OtlsConnectionInfo,
) -> c_int {
    ffi::call(|| {
        // SAFETY: contract passed on.
        unsafe {
            get(c, out, |c| {
                Ok(ffi::into_raw(OtlsConnectionInfo::new(c.info())))
            })
        }
    })
}

/// Frees `c`; nothing if NULL.
///
/// # Safety
///
/// `c` NULL or a connection created by `otls_client_connection_new` /
/// `otls_server_connection_new`, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_connection_free(c: *mut OtlsConnection) {
    ffi::guard((), || {
        // SAFETY: NULL or a live handle given up by the caller (contract).
        unsafe { ffi::free(c) }
    });
}
