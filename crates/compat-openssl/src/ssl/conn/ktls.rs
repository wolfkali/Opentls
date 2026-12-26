//! Linux kernel TLS (`SSL_OP_ENABLE_KTLS`, decisions.md §1.38), as
//! OpenSSL 4.0 does it on socket BIOs (`ssl/record/methods/ktls_meth.c`,
//! `crypto/bio/bss_sock.c`).
//!
//! - At the end of the handshake, with `SSL_OP_ENABLE_KTLS` set on the
//!   context or the connection, each direction whose BIO is a socket BIO
//!   (`SSL_set_fd`, `BIO_new_socket`) is handed to the kernel when it can be
//!   (`tls` module present, AES-128/256-GCM or ChaCha20-Poly1305, TLS 1.3 or
//!   1.2, nothing buffered); otherwise the connection silently stays in user
//!   space, as OpenSSL does. `BIO_get_ktls_send` / `BIO_get_ktls_recv` then
//!   report it.
//! - Sending in the kernel: `SSL_write` writes the plaintext to the socket
//!   (same partial-write and `WANT_WRITE` rules), alerts and post-handshake
//!   messages go out with a `TLS_SET_RECORD_TYPE` control message, a TLS 1.3
//!   key update rekeys the kernel after its `KeyUpdate` record.
//! - Receiving in the kernel: `SSL_read` / `SSL_peek` read the plaintext with
//!   `recvmsg`; non-data records (tickets, `KeyUpdate`, post-handshake
//!   authentication, alerts) are handed back to the connection, the receive
//!   key is reinstalled after a `KeyUpdate`.
//! - `SSL_sendfile`: `sendfile(2)` on a socket whose sending direction is in
//!   the kernel; otherwise -1 with `SSL_R_UNINITIALIZED`, like OpenSSL.
//!
//! Deviations: DTLS and QUIC connections never use it (as OpenSSL); the
//! `SSL_OP_ENABLE_KTLS_TX_ZEROCOPY_SENDFILE` option is accepted with no
//! effect (zero-copy `sendfile` would let a file change after the record is
//! sealed).
//!
//! Validation: `tests/ktls.rs` (C ABI over loopback TCP, skipped without the
//! kernel module).

use super::{Conn, Goal, Inner, Io, Stop, pha};
use crate::err::{lib, raise_at};
use crate::ssl::{raise_ssl, raise_tls, reason};
use core::ffi::{CStr, c_int};
use std::os::fd::BorrowedFd;
use tls_proto::Error;
use tls_proto::alert::AlertDescription;
use tls_proto::ktls::{KtlsDirection, KtlsTx};
use tls_proto::record::MAX_PLAINTEXT_LEN;

/// `SSL_OP_ENABLE_KTLS`.
const OP_ENABLE_KTLS: u64 = 1 << 3;
/// `SSL_R_UNINITIALIZED`.
const UNINITIALIZED: c_int = 276;
/// `EBADMSG` (Linux).
const EBADMSG: i32 = 74;
/// `EMSGSIZE` (Linux).
const EMSGSIZE: i32 = 90;

/// Kernel TLS state of a connection.
#[derive(Default)]
pub(super) struct ConnKtls {
    /// Sending direction in the kernel.
    pub(super) tx: bool,
    /// Receiving direction in the kernel.
    pub(super) rx: bool,
    /// Non-data record being sent: content type, bytes, bytes already
    /// taken (kept across `WANT_WRITE`).
    pending: Option<(u8, Vec<u8>, usize)>,
}

/// Descriptor of a socket BIO.
fn socket_fd(io: Io) -> Option<c_int> {
    match io {
        // SAFETY: BIO held by the connection.
        Io::Bio(b) => unsafe { crate::bio::bio_mut(b) }.and_then(|b| b.socket_fd()),
        Io::None => None,
    }
}

/// Records the directions in the kernel on the socket BIO `io`.
fn mark_bio(io: Io, tx: bool, rx: bool) {
    if let Io::Bio(b) = io {
        // SAFETY: BIO held by the connection.
        if let Some(b) = unsafe { crate::bio::bio_mut(b) } {
            b.set_ktls(tx, rx);
        }
    }
}

/// Calls `f` with the socket descriptor `fd` borrowed for the call.
fn with_fd<R>(fd: c_int, f: impl FnOnce(BorrowedFd<'_>) -> R) -> Option<R> {
    if fd < 0 {
        return None;
    }
    // SAFETY: (a) `fd` is non-negative: the descriptor of a socket BIO
    // held by the connection (or given by the caller of `SSL_sendfile`);
    // (b) the C contract keeps it open while the `SSL` uses it; (c) it is
    // borrowed for the duration of `f` only, never closed here.
    let b = unsafe { BorrowedFd::borrow_raw(fd) };
    Some(f(b))
}

/// `errno` of a system error (0 if none).
fn errno(e: &std::io::Error) -> i32 {
    e.raw_os_error().unwrap_or(0)
}

/// System error as an engine stop.
fn io_stop(e: &std::io::Error, write: bool) -> Stop {
    match e.kind() {
        std::io::ErrorKind::WouldBlock if write => Stop::WantWrite,
        std::io::ErrorKind::WouldBlock => Stop::WantRead,
        _ => Stop::Syscall(errno(e)),
    }
}

/// Hands one direction to the kernel; `false` (nothing changed) if the
/// connection or the kernel refuses.
fn offload(c: &mut Conn, fd: c_int, dir: KtlsDirection) -> Result<bool, Error> {
    use crypto_core::ktls::Direction;
    let Ok(keys) = c.c().ktls_export(dir) else {
        return Ok(false);
    };
    let info = keys.crypto_info()?;
    drop(keys);
    let d = match dir {
        KtlsDirection::Tx => Direction::Tx,
        KtlsDirection::Rx => Direction::Rx,
    };
    if with_fd(fd, |f| crypto_core::ktls::set_crypto(f, d, &info)).is_none_or(|r| r.is_err()) {
        return Ok(false);
    }
    drop(info);
    c.c().ktls_commit(dir)?;
    Ok(true)
}

impl Inner {
    /// End of the handshake: hands the directions to the kernel if
    /// `SSL_OP_ENABLE_KTLS` asks for it (OpenSSL: silently stays in user
    /// space when that is not possible).
    pub(super) fn ktls_after_handshake(&mut self, func: &CStr) {
        if self.s.options & OP_ENABLE_KTLS == 0
            || self.quic.is_some()
            || self.dtls.is_some()
            || self.ktls.tx
            || self.ktls.rx
        {
            return;
        }
        let (wfd, rfd) = (socket_fd(self.wio), socket_fd(self.rio));
        if wfd.is_none() && rfd.is_none() {
            return;
        }
        // The kernel must start receiving at a record boundary.
        let rx_ready = rfd.is_some() && self.ktls_complete_record(func);
        let mut attached = Vec::with_capacity(2);
        let mut attach = |fd: c_int| {
            if attached.contains(&fd) {
                return true;
            }
            let ok = with_fd(fd, crypto_core::ktls::enable_ulp).is_some_and(|r| r.is_ok());
            if ok {
                attached.push(fd);
            }
            ok
        };
        let Some(c) = &mut self.conn else {
            return;
        };
        let mut result = Ok(());
        if let Some(fd) = wfd.filter(|&f| self.out_pos >= self.out.len() && attach(f)) {
            match offload(c, fd, KtlsDirection::Tx) {
                Ok(v) => self.ktls.tx = v,
                Err(e) => result = Err(e),
            }
        }
        if result.is_ok()
            && rx_ready
            && let Some(fd) = rfd.filter(|&f| attach(f))
        {
            match offload(c, fd, KtlsDirection::Rx) {
                Ok(v) => self.ktls.rx = v,
                Err(e) => result = Err(e),
            }
        }
        if let Err(e) = result {
            // The kernel took a key the connection no longer matches.
            raise_tls(&e, func);
        }
        if self.wio == self.rio {
            mark_bio(self.wio, self.ktls.tx, self.ktls.rx);
        } else {
            mark_bio(self.wio, self.ktls.tx, false);
            mark_bio(self.rio, false, self.ktls.rx);
        }
    }

    /// Reads exactly what completes a partial record held by the connection;
    /// `false` if that is not possible now (the receiving direction then
    /// stays in user space).
    fn ktls_complete_record(&mut self, func: &CStr) -> bool {
        loop {
            if !self.inbuf.is_empty() {
                return false;
            }
            let Some(c) = &self.conn else {
                return false;
            };
            let gap = c.r().ktls_record_boundary_gap();
            if gap == 0 {
                return true;
            }
            let mut buf = vec![0u8; gap];
            match self.rio.read(&mut buf) {
                super::IoOutcome::Done(n) if n > 0 => {
                    self.inbuf
                        .extend_from_slice(buf.get(..n).unwrap_or_default());
                }
                _ => return false,
            }
            if self.feed(func).is_err() {
                return false;
            }
        }
    }

    /// Sending in the kernel: sends the queued non-data records and
    /// installs the queued sending keys, in order.
    pub(super) fn ktls_flush_control(&mut self, func: &CStr) -> Result<(), Stop> {
        if !self.ktls.tx {
            return Ok(());
        }
        let fd = socket_fd(self.wio).ok_or(Stop::Syscall(0))?;
        loop {
            if self.ktls.pending.is_none() {
                let Some(c) = &mut self.conn else {
                    return Ok(());
                };
                match c.c().ktls_next_tx() {
                    None => return Ok(()),
                    Some(KtlsTx::Record { content_type, data }) => {
                        self.ktls.pending = Some((content_type.to_u8(), data, 0));
                    }
                    Some(KtlsTx::Rekey(keys)) => {
                        let info = keys.crypto_info().map_err(|e| {
                            raise_tls(&e, func);
                            Stop::Fatal
                        })?;
                        drop(keys);
                        let r = with_fd(fd, |f| {
                            crypto_core::ktls::set_crypto(
                                f,
                                crypto_core::ktls::Direction::Tx,
                                &info,
                            )
                        });
                        if let Some(Err(e)) = r {
                            raise_at(lib::SYS, errno(&e), func, file!(), line!(), None);
                            return Err(Stop::Fatal);
                        }
                    }
                }
                continue;
            }
            let Some((typ, data, at)) = self.ktls.pending.as_mut() else {
                return Ok(());
            };
            let rest = data.get(*at..).unwrap_or_default();
            if rest.is_empty() {
                self.ktls.pending = None;
                continue;
            }
            let typ = *typ;
            match with_fd(fd, |f| crypto_core::ktls::send_record(f, typ, rest)) {
                Some(Ok(0)) | None => return Err(Stop::Syscall(0)),
                Some(Ok(n)) => *at += n,
                Some(Err(e)) => return Err(io_stop(&e, true)),
            }
        }
    }

    /// Receiving in the kernel: one `recvmsg`. Application data is appended
    /// to `peeked` (served by `SSL_read` / `SSL_peek`; dropped while waiting
    /// for `close_notify`); any other record goes to the connection.
    pub(super) fn ktls_fill(&mut self, goal: Goal, func: &CStr) -> Result<(), Stop> {
        let fd = socket_fd(self.rio).ok_or(Stop::Syscall(0))?;
        let at = self.peeked.len();
        self.peeked.resize(at + MAX_PLAINTEXT_LEN, 0);
        let got = with_fd(fd, |f| {
            crypto_core::ktls::recv_record(f, self.peeked.get_mut(at..).unwrap_or_default())
        });
        let (typ, n) = match got {
            Some(Ok(v)) => v,
            Some(Err(e)) => {
                self.peeked.truncate(at);
                let alert = match e.raw_os_error() {
                    Some(EBADMSG) => AlertDescription::BadRecordMac,
                    Some(EMSGSIZE) => AlertDescription::RecordOverflow,
                    _ => return Err(io_stop(&e, false)),
                };
                if let Some(c) = &mut self.conn {
                    let err = c.c().ktls_receive_failed(alert);
                    return Err(self.fatal(&err, func));
                }
                return Err(Stop::Fatal);
            }
            None => {
                self.peeked.truncate(at);
                return Err(Stop::Syscall(0));
            }
        };
        if n == 0 {
            self.peeked.truncate(at);
            return Err(Stop::Eof);
        }
        if typ == crypto_core::ktls::RECORD_APPLICATION_DATA {
            let keep = if goal == Goal::Shutdown { at } else { at + n };
            self.peeked.truncate(keep);
            return Ok(());
        }
        let data = self.peeked.get(at..at + n).unwrap_or_default().to_vec();
        self.peeked.truncate(at);
        let Some(c) = &mut self.conn else {
            return Err(Stop::Fatal);
        };
        let answers = pha::answers(c);
        let r = c.c().ktls_receive_record(typ, &data);
        if pha::answers(c) != answers {
            self.clear_peer_certs();
        }
        self.collect_sessions();
        if let Err(e) = r {
            return Err(self.fatal(&e, func));
        }
        // Receive key after a `KeyUpdate` (the kernel waits for it).
        let rekey = self.conn.as_mut().and_then(|c| c.c().take_ktls_rx_rekey());
        if let Some(keys) = rekey {
            let info = keys.crypto_info().map_err(|e| {
                raise_tls(&e, func);
                Stop::Fatal
            })?;
            drop(keys);
            let r = with_fd(fd, |f| {
                crypto_core::ktls::set_crypto(f, crypto_core::ktls::Direction::Rx, &info)
            });
            if let Some(Err(e)) = r {
                raise_at(lib::SYS, errno(&e), func, file!(), line!(), None);
                return Err(Stop::Fatal);
            }
        }
        Ok(())
    }

    /// Sending in the kernel: `len` bytes of application data queued for
    /// the socket (key limit accounting, TLS 1.3 key update near it).
    pub(super) fn ktls_sent(&mut self, len: usize) -> Result<(), Error> {
        match &mut self.conn {
            Some(c) => c.c().ktls_sent(len),
            None => Ok(()),
        }
    }

    /// `SSL_sendfile`.
    fn sendfile(&mut self, fd: c_int, offset: i64, size: usize) -> isize {
        let func = c"SSL_sendfile";
        if self.sh().role.get() == super::Role::Any && self.conn.is_none() {
            raise_ssl(UNINITIALIZED, func, None);
            return -1;
        }
        if self.sent_shutdown {
            raise_ssl(reason::PROTOCOL_IS_SHUTDOWN, func, None);
            self.last_error = super::ERROR_SSL;
            return -1;
        }
        if !self.ktls.tx {
            raise_ssl(UNINITIALIZED, func, None);
            return -1;
        }
        // Pending records and alerts first, then the file.
        if let Err(s) = self.flush() {
            return isize::try_from(self.stop(s, func)).unwrap_or(-1);
        }
        let Some(sock) = socket_fd(self.wio) else {
            raise_ssl(UNINITIALIZED, func, None);
            return -1;
        };
        let Ok(offset) = u64::try_from(offset) else {
            raise_at(
                lib::SYS,
                22,
                func,
                file!(),
                line!(),
                Some("ktls_sendfile failure"),
            );
            return -1;
        };
        let r = with_fd(sock, |s| {
            with_fd(fd, |f| crypto_core::ktls::sendfile(s, f, offset, size))
        })
        .flatten();
        match r {
            Some(Ok(n)) => {
                if let Err(e) = self.ktls_sent(n) {
                    let s = self.fatal(&e, func);
                    return isize::try_from(self.stop(s, func)).unwrap_or(-1);
                }
                let _ = self.ktls_flush_control(func);
                self.last_error = super::ERROR_NONE;
                isize::try_from(n).unwrap_or(isize::MAX)
            }
            Some(Err(e))
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                ) || e.raw_os_error() == Some(16) =>
            {
                // EAGAIN, EINTR, EBUSY: retry (`BIO_set_retry_write`).
                if let Io::Bio(b) = self.wio {
                    // SAFETY: BIO held by the connection.
                    unsafe { crate::bio::BIO_set_flags(b, 0x0a) };
                }
                self.last_error = super::ERROR_WANT_WRITE;
                -1
            }
            Some(Err(e)) => {
                raise_at(
                    lib::SYS,
                    errno(&e),
                    func,
                    file!(),
                    line!(),
                    Some("ktls_sendfile failure"),
                );
                self.last_error = super::ERROR_SYSCALL;
                -1
            }
            None => {
                raise_at(
                    lib::SYS,
                    9,
                    func,
                    file!(),
                    line!(),
                    Some("ktls_sendfile failure"),
                );
                self.last_error = super::ERROR_SYSCALL;
                -1
            }
        }
    }
}

/// `SSL_sendfile`: sends `size` bytes of the file `fd` from `offset` on a
/// connection whose sending direction is in kernel TLS (`sendfile(2)`, the
/// kernel builds the records). Without kernel TLS: -1 and
/// `SSL_R_UNINITIALIZED` (the caller falls back to `SSL_write`, as with
/// OpenSSL). `flags` is ignored on Linux, as by OpenSSL.
///
/// # Safety
///
/// `s`: null or a valid connection; `fd`: a descriptor open for reading.
#[unsafe(export_name = "opentls_libssl_SSL_sendfile")]
pub unsafe extern "C" fn SSL_sendfile(
    s: *mut super::Ssl,
    fd: c_int,
    offset: i64,
    size: usize,
    _flags: c_int,
) -> isize {
    crate::ffi::guard(-1, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(mut s) = (unsafe { super::ssl_mut(s) }) else {
            return 0;
        };
        s.sendfile(fd, offset, size)
    })
}
