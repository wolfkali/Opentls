//! Blocking TLS stream over a caller-owned file descriptor (`otls_stream`):
//! `opentls::TlsStream` over a borrowed fd (`docs/specs/opentls-ffi.md`
//! §9). The descriptor stays owned by the caller: it is never closed by
//! this library and must stay open, and in blocking mode, until
//! `otls_stream_free`.

use crate::config::{OtlsClientConfig, OtlsServerConfig};
use crate::error::Failure;
use crate::ffi::{self, Out};
use crate::info::OtlsConnectionInfo;
use core::ffi::{c_char, c_int};
use core::mem::ManuallyDrop;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{FromRawFd, RawFd};

/// Read / write over a descriptor that this library does not own: the
/// `File` is never dropped, so the descriptor is never closed.
pub(crate) struct BorrowedFdIo {
    /// The caller's descriptor.
    file: ManuallyDrop<File>,
}

impl BorrowedFdIo {
    /// Borrows `fd`.
    ///
    /// # Safety
    ///
    /// `fd` must be an open descriptor that stays open, and is not closed
    /// nor reused by the caller, for the lifetime of the returned value.
    pub(crate) unsafe fn new(fd: RawFd) -> Result<Self, Failure> {
        if fd < 0 {
            return Err(Failure::invalid("fd", "negative file descriptor"));
        }
        // SAFETY: (a) `fd` ≥ 0 and open (contract); (b) the `File` only
        // issues read / write calls on it; (c) wrapped in `ManuallyDrop`, so
        // ownership is never exercised: the descriptor is not closed, and
        // the caller keeps it open for the lifetime of the stream (contract).
        let file = unsafe { File::from_raw_fd(fd) };
        Ok(Self {
            file: ManuallyDrop::new(file),
        })
    }
}

impl Read for BorrowedFdIo {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (&*self.file).read(buf)
    }
}

impl Write for BorrowedFdIo {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        (&*self.file).write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Opaque `otls_stream`: blocking TLS stream over a borrowed descriptor.
pub struct OtlsStream {
    /// Stream of the native API.
    pub(crate) inner: opentls::TlsStream<BorrowedFdIo>,
    /// Sessions received and not taken yet (client side).
    pub(crate) sessions: std::collections::VecDeque<opentls::Session>,
}

impl core::fmt::Debug for OtlsStream {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OtlsStream").finish_non_exhaustive()
    }
}

/// Connects over the connected socket `fd` to `server_name` and completes
/// the handshake (server chain and name verified).
///
/// # Safety
///
/// `config` NULL or live; `server_name` a NUL-terminated string; `fd` an
/// open blocking descriptor kept open until `otls_stream_free`; `out`
/// writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_stream_connect_fd(
    config: *const OtlsClientConfig,
    server_name: *const c_char,
    fd: c_int,
    out: *mut *mut OtlsStream,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: `config` NULL (refused) or live, read only (contract).
        let config = unsafe { ffi::handle(config, "config") }?;
        // SAFETY: `server_name` NULL (refused) or a C string, bounded.
        let name = unsafe { ffi::cstr(server_name, "server_name") }?;
        // SAFETY: `fd` open until `otls_stream_free` (contract).
        let io = unsafe { BorrowedFdIo::new(fd) }?;
        let inner = opentls::TlsStream::connect(&config.inner, name, io)?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out.set_handle(OtlsStream {
                inner,
                sessions: std::collections::VecDeque::new(),
            });
        };
        Ok(())
    })
}

/// Accepts a client on the connected socket `fd` and completes the
/// handshake.
///
/// # Safety
///
/// `config` NULL or live; `fd` an open blocking descriptor kept open until
/// `otls_stream_free`; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_stream_accept_fd(
    config: *const OtlsServerConfig,
    fd: c_int,
    out: *mut *mut OtlsStream,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: `config` NULL (refused) or live, read only (contract).
        let config = unsafe { ffi::handle(config, "config") }?;
        // SAFETY: `fd` open until `otls_stream_free` (contract).
        let io = unsafe { BorrowedFdIo::new(fd) }?;
        let inner = opentls::TlsStream::accept(&config.inner, io)?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out.set_handle(OtlsStream {
                inner,
                sessions: std::collections::VecDeque::new(),
            });
        };
        Ok(())
    })
}

/// Reads decrypted data into `buf` (at most `cap` bytes), blocking until at
/// least one byte is available; `*read` = 0 means the peer closed cleanly
/// (`close_notify`). A close without `close_notify` is `OTLS_ERR_IO`.
///
/// # Safety
///
/// `s` NULL or live, exclusive; `buf` writable over `cap` bytes; `read`
/// writable for one `size_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_stream_read(
    s: *mut OtlsStream,
    buf: *mut u8,
    cap: usize,
    read: *mut usize,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(read, "read")?;
        // SAFETY: `s` NULL (refused) or live, exclusive (contract).
        let s = unsafe { ffi::handle_mut(s, "stream") }?;
        // SAFETY: `buf` writable over `cap` bytes, exclusive (contract).
        let buf = unsafe { ffi::bytes_mut(buf, cap, "buf") }?;
        let n = loop {
            match s.inner.read(buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                r => break r.map_err(opentls::Error::from)?,
            }
        };
        // SAFETY: `read` writable for one `size_t` (contract).
        unsafe { out.set(n) };
        Ok(())
    })
}

/// Encrypts and sends all `len` bytes (blocking).
///
/// # Safety
///
/// `s` NULL or live, exclusive; `data` readable over `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_stream_write(
    s: *mut OtlsStream,
    data: *const u8,
    len: usize,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `s` NULL (refused) or live, exclusive (contract).
        let s = unsafe { ffi::handle_mut(s, "stream") }?;
        // SAFETY: `data` readable over `len` bytes (contract).
        let data = unsafe { ffi::bytes(data, len, "data") }?;
        s.inner.write_all(data).map_err(opentls::Error::from)?;
        s.inner.flush().map_err(opentls::Error::from)?;
        Ok(())
    })
}

/// Sends `close_notify` (the descriptor stays open).
///
/// # Safety
///
/// `s` NULL or live, exclusive.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_stream_shutdown(s: *mut OtlsStream) -> c_int {
    ffi::call(|| {
        // SAFETY: `s` NULL (refused) or live, exclusive (contract).
        let s = unsafe { ffi::handle_mut(s, "stream") }?;
        s.inner.shutdown()?;
        Ok(())
    })
}

/// Snapshot of the negotiated parameters of `s` (`otls_connection_info`).
///
/// # Safety
///
/// `s` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_stream_get_info(
    s: *const OtlsStream,
    out: *mut *mut OtlsConnectionInfo,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: `s` NULL (refused) or live, read only (contract).
        let s = unsafe { ffi::handle(s, "stream") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out.set_handle(OtlsConnectionInfo::new(s.inner.info())) };
        Ok(())
    })
}

/// Frees `s` without sending `close_notify` and without closing the
/// descriptor; nothing if NULL.
///
/// # Safety
///
/// `s` NULL or a stream of this library, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_stream_free(s: *mut OtlsStream) {
    ffi::guard((), || {
        // SAFETY: NULL or a live handle given up by the caller (contract).
        unsafe { ffi::free(s) }
    });
}
