//! Linux kernel TLS system calls (decisions.md §1.38): `setsockopt`
//! (`TCP_ULP`, `SOL_TLS` / `TLS_TX` / `TLS_RX`), `sendmsg` with a
//! `TLS_SET_RECORD_TYPE` control message, `recvmsg` with room for the
//! `TLS_GET_RECORD_TYPE` control message, and `sendfile`.
//!
//! Only the system calls live here; the layout of the `tls12_crypto_info_*`
//! structures and the parsing of control messages are safe code in
//! [`crate::ktls`]. Declared without the `libc` crate (decisions.md §1.3):
//! the `msghdr` / `iovec` layouts below are those of Linux on 64-bit
//! little-endian targets (x86_64, aarch64), for glibc and musl alike (musl's
//! 32-bit `msg_iovlen` / `msg_controllen` followed by zero padding read the
//! same bytes as a little-endian `size_t`). Other targets get
//! `ErrorKind::Unsupported` from [`crate::ktls`].
//!
//! The descriptor always comes from a [`BorrowedFd`]: it is open for the
//! duration of the call (no raw descriptor is trusted).
//!
//! Validation: `crate::ktls` tests (layouts, control messages; loopback
//! tests skip cleanly when the `tls` module is not loaded) and
//! `tests/ktls.rs` of `tls-proto` / `opentls`.

use core::ffi::{c_int, c_uint, c_void};
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};

/// `struct iovec`.
#[repr(C)]
struct IoVec {
    /// `iov_base`.
    base: *mut c_void,
    /// `iov_len`.
    len: usize,
}

/// `struct msghdr` (64-bit Linux).
#[repr(C)]
struct MsgHdr {
    /// `msg_name` (unused: connected stream socket).
    name: *mut c_void,
    /// `msg_namelen` (followed by 4 bytes of padding).
    namelen: c_uint,
    /// `msg_iov`.
    iov: *mut IoVec,
    /// `msg_iovlen`.
    iovlen: usize,
    /// `msg_control`.
    control: *mut c_void,
    /// `msg_controllen`.
    controllen: usize,
    /// `msg_flags`.
    flags: c_int,
}

unsafe extern "C" {
    /// `int setsockopt(int, int, int, const void *, socklen_t)`.
    fn setsockopt(fd: c_int, level: c_int, name: c_int, val: *const c_void, len: c_uint) -> c_int;
    /// `ssize_t sendmsg(int, const struct msghdr *, int)`.
    fn sendmsg(fd: c_int, msg: *const MsgHdr, flags: c_int) -> isize;
    /// `ssize_t recvmsg(int, struct msghdr *, int)`.
    fn recvmsg(fd: c_int, msg: *mut MsgHdr, flags: c_int) -> isize;
    /// `ssize_t sendfile(int out, int in, off_t *offset, size_t count)`
    /// (`off_t` is 64-bit on 64-bit Linux).
    fn sendfile(out: c_int, input: c_int, offset: *mut i64, count: usize) -> isize;
}

/// Converts a `-1` return into the current `errno`.
fn check(r: isize) -> io::Result<usize> {
    usize::try_from(r).map_err(|_| io::Error::last_os_error())
}

/// `setsockopt(fd, level, name, val, val.len())`.
pub(crate) fn set_option(
    fd: BorrowedFd<'_>,
    level: c_int,
    name: c_int,
    val: &[u8],
) -> io::Result<()> {
    let len = c_uint::try_from(val.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    // SAFETY: (a) `fd` is borrowed, hence open for the call; `val` is a live
    // slice, non-null (possibly dangling only when empty, with `len` 0);
    // (b) the kernel reads at most `len` bytes from it; (c) shared borrow, not
    // retained after the call.
    let r = unsafe { setsockopt(fd.as_raw_fd(), level, name, val.as_ptr().cast(), len) };
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// `sendmsg` of `data` with the control buffer `control` (already
/// encoded, 8-byte aligned; empty: none); retries after `EINTR`.
pub(crate) fn send_with_control(
    fd: BorrowedFd<'_>,
    data: &[u8],
    control: &mut [u64],
) -> io::Result<usize> {
    let mut iov = IoVec {
        base: data.as_ptr().cast_mut().cast(),
        len: data.len(),
    };
    // No control message: a null pointer with a zero length.
    let control_ptr = if control.is_empty() {
        core::ptr::null_mut()
    } else {
        control.as_mut_ptr().cast()
    };
    let msg = MsgHdr {
        name: core::ptr::null_mut(),
        namelen: 0,
        iov: &raw mut iov,
        iovlen: 1,
        control: control_ptr,
        controllen: size_of_val(control),
        flags: 0,
    };
    loop {
        // SAFETY: (a) `fd` is borrowed (open); `msg` points to locals that
        // outlive the call: one `iovec` describing `data` (read only by
        // `sendmsg`, despite the `*mut` of the C type) and the aligned
        // `control` buffer of `controllen` bytes (null with a zero length when
        // empty); (b) both lengths are those
        // of the live slices; (c) nothing is retained after the call.
        let r = unsafe { sendmsg(fd.as_raw_fd(), &raw const msg, 0) };
        match check(r) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            other => return other,
        }
    }
}

/// `recvmsg` into `buf` with the control buffer `control` (8-byte
/// aligned); returns the bytes received, the control bytes written by the
/// kernel and `msg_flags`. Retries after `EINTR`.
pub(crate) fn recv_with_control(
    fd: BorrowedFd<'_>,
    buf: &mut [u8],
    control: &mut [u64],
) -> io::Result<(usize, usize, c_int)> {
    let mut iov = IoVec {
        base: buf.as_mut_ptr().cast(),
        len: buf.len(),
    };
    let capacity = size_of_val(control);
    let mut msg = MsgHdr {
        name: core::ptr::null_mut(),
        namelen: 0,
        iov: &raw mut iov,
        iovlen: 1,
        control: control.as_mut_ptr().cast(),
        controllen: capacity,
        flags: 0,
    };
    loop {
        msg.controllen = capacity;
        // SAFETY: (a) `fd` is borrowed (open); `msg` points to locals that
        // outlive the call: one `iovec` over the writable `buf` and the
        // writable, aligned `control` buffer; (b) the kernel writes at most
        // `buf.len()` and `capacity` bytes respectively and updates
        // `controllen` / `flags` in `msg`; (c) exclusive borrows for the call,
        // nothing retained after it.
        let r = unsafe { recvmsg(fd.as_raw_fd(), &raw mut msg, 0) };
        match check(r) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
            Ok(n) => return Ok((n, msg.controllen.min(capacity), msg.flags)),
        }
    }
}

/// `sendfile(out, input, &offset, count)`; returns the bytes sent (the
/// offset is the caller's, not the descriptor's).
pub(crate) fn send_file(
    out: BorrowedFd<'_>,
    input: BorrowedFd<'_>,
    offset: u64,
    count: usize,
) -> io::Result<usize> {
    let mut off = i64::try_from(offset).map_err(|_| io::ErrorKind::InvalidInput)?;
    // SAFETY: (a) both descriptors are borrowed (open); `off` is a live
    // local; (b) the kernel reads and updates one `off_t`; (c) exclusive
    // borrow of `off` for the call.
    let r = unsafe { sendfile(out.as_raw_fd(), input.as_raw_fd(), &raw mut off, count) };
    check(r)
}
