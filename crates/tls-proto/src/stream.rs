//! Stream adapters on top of the I/O-free core
//! (`docs/specs/tls-proto.md` §2.1).
//!
//! - [`Connection`]: interface common to
//!   [`ClientConnection`](crate::client::ClientConnection) and
//!   [`ServerConnection`](crate::server::ServerConnection).
//! - [`Stream`]: **blocking** stream on top of `std::io::Read` +
//!   `Write` (basis of the future `libssl` of `compat-openssl`); implements
//!   `Read` and `Write` itself.
//! - [`AsyncStream`]: **asynchronous** stream on top of the minimal trait
//!   [`AsyncTransport`] (`core::task::Poll`), with no dependency on an
//!   executor: a thin adaptation on the application side is enough for Tokio,
//!   async-std, smol, …
//! - Deferred operations (module [`step`](crate::step)): completed by
//!   an optional driver ([`SyncDriver`], [`OperationDriver`]); without a
//!   driver, the stream returns an error and the application can
//!   complete them itself through [`Stream::connection_mut`].
//!
//! Reading: an end of the transport stream without `close_notify` is an
//! error (`UnexpectedEof`, possible truncation), never a normal end of
//! data. Any alert produced by an error is emitted
//! (best effort) before the error is returned.
//!
//! Validation: `tests/streams.rs` (blocking over a local socket,
//! asynchronous with a minimal executor); `tests/openssl_interop.rs`.

use crate::Error;
use crate::alert::AlertDescription;
use crate::ktls::{KtlsDirection, KtlsKeys, KtlsStatus, KtlsTx};
use crate::record::{HEADER_LEN, MAX_CIPHERTEXT_LEN_TLS13, MAX_PLAINTEXT_LEN};
use crate::step::{Completion, PendingOperation};
use core::task::{Context, Poll, ready};
use std::io::{self, BufRead, Read, Write};

/// Size of the exchange buffers with the transport (one record).
const IO_BUF: usize = HEADER_LEN + MAX_CIPHERTEXT_LEN_TLS13;

/// Common interface of I/O-free connections.
pub trait Connection {
    /// See `ClientConnection::read_tls`.
    fn read_tls(&mut self, data: &[u8]) -> usize;
    /// See `ClientConnection::process`.
    ///
    /// # Errors
    ///
    /// Fatal error.
    fn process(&mut self) -> Result<(), Error>;
    /// See `ClientConnection::wants_write`.
    fn wants_write(&self) -> bool;
    /// See `ClientConnection::write_tls`.
    fn write_tls(&mut self, buf: &mut [u8]) -> usize;
    /// See `ClientConnection::send`.
    ///
    /// # Errors
    ///
    /// Handshake not finished, connection closed or failed.
    fn send(&mut self, data: &[u8]) -> Result<(), Error>;
    /// See `ClientConnection::recv`.
    fn recv(&mut self, buf: &mut [u8]) -> usize;
    /// See `ClientConnection::peek_plaintext`.
    fn peek_plaintext(&self) -> &[u8];
    /// See `ClientConnection::consume_plaintext`.
    fn consume_plaintext(&mut self, n: usize);
    /// See `ClientConnection::tls_read_buffer`; `None` (default) when the
    /// connection does not lend its input buffer: the streams then read
    /// into their own buffer and pass it to [`Self::read_tls`].
    fn tls_read_buffer(&mut self) -> Option<&mut [u8]> {
        None
    }
    /// See `ClientConnection::commit_tls_read`.
    fn commit_tls_read(&mut self, n: usize) {
        let _ = n;
    }
    /// Moves the bytes to emit to the end of `out` (see
    /// `ClientConnection::append_tls`: no copy when `out` is empty). The
    /// default goes through [`Self::write_tls`].
    fn append_tls(&mut self, out: &mut Vec<u8>) {
        loop {
            let at = out.len();
            out.resize(at + IO_BUF, 0);
            let n = self.write_tls(out.get_mut(at..).unwrap_or_default());
            out.truncate(at + n);
            if n == 0 {
                break;
            }
        }
    }
    /// See `ClientConnection::is_handshaking`.
    fn is_handshaking(&self) -> bool;
    /// See `ClientConnection::peer_has_closed`.
    fn peer_has_closed(&self) -> bool;
    /// See `ClientConnection::close`.
    ///
    /// # Errors
    ///
    /// Failure to protect the alert.
    fn close(&mut self) -> Result<(), Error>;
    /// See `ClientConnection::pending_operation`.
    fn pending_operation(&self) -> Option<PendingOperation<'_>>;
    /// See `ClientConnection::complete_operation`.
    ///
    /// # Errors
    ///
    /// Unexpected operation or fatal error.
    fn complete_operation(&mut self, completion: Completion) -> Result<(), Error>;
    /// See `ClientConnection::ktls_export` (default: kernel TLS not
    /// supported).
    ///
    /// # Errors
    ///
    /// Direction that cannot be handed over.
    fn ktls_export(&self, dir: KtlsDirection) -> Result<KtlsKeys, Error> {
        let _ = dir;
        Err(Error::InvalidConfig(
            "kernel TLS not supported by this connection",
        ))
    }
    /// See `ClientConnection::ktls_commit`.
    ///
    /// # Errors
    ///
    /// Direction that cannot be handed over.
    fn ktls_commit(&mut self, dir: KtlsDirection) -> Result<(), Error> {
        let _ = dir;
        Err(Error::InvalidConfig(
            "kernel TLS not supported by this connection",
        ))
    }
    /// See `ClientConnection::ktls_next_tx`.
    fn ktls_next_tx(&mut self) -> Option<KtlsTx> {
        None
    }
    /// See `ClientConnection::take_ktls_rx_rekey`.
    fn take_ktls_rx_rekey(&mut self) -> Option<KtlsKeys> {
        None
    }
    /// See `ClientConnection::ktls_receive_record`.
    ///
    /// # Errors
    ///
    /// Fatal error.
    fn ktls_receive_record(&mut self, content_type: u8, data: &[u8]) -> Result<(), Error> {
        let _ = (content_type, data);
        Err(Error::InvalidConfig(
            "kernel TLS not supported by this connection",
        ))
    }
    /// See `ClientConnection::ktls_receive_failed`.
    fn ktls_receive_failed(&mut self, alert: AlertDescription) -> Error {
        Error::protocol(alert, "record refused by kernel TLS")
    }
    /// See `ClientConnection::ktls_record_boundary_gap`.
    fn ktls_record_boundary_gap(&self) -> usize {
        0
    }
    /// See `ClientConnection::ktls_sent`.
    ///
    /// # Errors
    ///
    /// Exhausted key.
    fn ktls_sent(&mut self, bytes: usize) -> Result<(), Error> {
        let _ = bytes;
        Ok(())
    }
}

/// TLS error seen as an I/O error.
fn tls_error(e: Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}

/// Deferred operation without a driver.
fn no_driver() -> io::Error {
    io::Error::other("TLS: deferred operation pending, no driver")
}

/// End of the transport without `close_notify`.
fn truncated() -> io::Error {
    io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "TLS: end of transport without close_notify",
    )
}

/// Synchronous driver for deferred operations.
pub type SyncDriver = Box<dyn FnMut(&PendingOperation<'_>) -> Completion + Send>;

/// Blocking TLS stream.
pub struct Stream<C, T> {
    /// I/O-free connection.
    conn: C,
    /// Transport.
    io: T,
    /// Bytes read from the transport, not yet accepted by the connection
    /// (only for connections that do not lend their input buffer; buffer
    /// reused from one read to the next).
    rx: Vec<u8>,
    /// Bytes to write to the transport: swapped with the connection's
    /// output buffer (no copy), capacity reused.
    tx: Vec<u8>,
    /// Driver for deferred operations.
    driver: Option<SyncDriver>,
    /// Kernel TLS ([`Stream::enable_ktls`]).
    #[cfg(unix)]
    ktls: Option<Box<KtlsIo>>,
}

/// Kernel TLS state of a blocking stream.
#[cfg(unix)]
struct KtlsIo {
    /// Duplicate of the socket's descriptor (same socket).
    fd: std::os::fd::OwnedFd,
    /// Directions in the kernel.
    status: KtlsStatus,
    /// Application data received into the stream's buffer (when the
    /// caller's was smaller than a record), not read yet: `rbuf[rpos..]`.
    rbuf: Vec<u8>,
    /// Read position in `rbuf`.
    rpos: usize,
}

/// `EBADMSG` (Linux): record not authenticated by the kernel.
#[cfg(unix)]
const EBADMSG: i32 = 74;
/// `EMSGSIZE` (Linux): record too long for the kernel.
#[cfg(unix)]
const EMSGSIZE: i32 = 90;

impl<C, T> core::fmt::Debug for Stream<C, T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Stream").finish_non_exhaustive()
    }
}

impl<C: Connection, T: Read + Write> Stream<C, T> {
    /// Associates `conn` with the transport `io`.
    pub const fn new(conn: C, io: T) -> Self {
        Self {
            conn,
            io,
            rx: Vec::new(),
            tx: Vec::new(),
            driver: None,
            #[cfg(unix)]
            ktls: None,
        }
    }

    /// Completes deferred operations with `driver`.
    #[must_use]
    pub fn with_driver(mut self, driver: SyncDriver) -> Self {
        self.driver = Some(driver);
        self
    }

    /// Connection.
    pub const fn connection(&self) -> &C {
        &self.conn
    }

    /// Connection (to complete a deferred operation, for example).
    pub const fn connection_mut(&mut self) -> &mut C {
        &mut self.conn
    }

    /// Transport.
    pub const fn transport_mut(&mut self) -> &mut T {
        &mut self.io
    }

    /// Separates connection and transport. After [`Self::enable_ktls`], the
    /// directions handed to the kernel stay there: the connection no longer
    /// has their keys.
    pub fn into_parts(self) -> (C, T) {
        (self.conn, self.io)
    }

    /// Directions handed to the kernel by `Self::enable_ktls`.
    #[must_use]
    pub fn ktls_status(&self) -> KtlsStatus {
        #[cfg(unix)]
        if let Some(k) = &self.ktls {
            return k.status;
        }
        KtlsStatus::default()
    }

    /// Receiving direction in the kernel?
    #[cfg(unix)]
    fn ktls_rx(&self) -> bool {
        self.ktls_status().rx
    }

    /// Hands the record protection of the established connection to Linux
    /// kernel TLS (decisions.md §1.38) on `fd`, the descriptor of the
    /// transport's TCP socket: completes the handshake, finishes reading a
    /// partial record, attaches the `tls` layer and offloads each direction
    /// the kernel accepts (AES-128/256-GCM, ChaCha20-Poly1305, TLS 1.3 and
    /// 1.2). Returns the directions offloaded; nothing offloaded (no `tls`
    /// module, unsupported system…) leaves the stream working in user space,
    /// unchanged. Afterwards reads and writes of the offloaded directions go
    /// to the socket through a duplicate of `fd` (the transport `T` is no
    /// longer used for them); `NewSessionTicket`, `KeyUpdate` (both
    /// directions, the kernel is rekeyed), post-handshake authentication and
    /// alerts keep working. Blocking sockets only.
    ///
    /// # Errors
    ///
    /// Handshake or transport error; a failure after the kernel took a key
    /// (the connection is then unusable).
    #[cfg(unix)]
    pub fn enable_ktls(&mut self, fd: std::os::fd::BorrowedFd<'_>) -> io::Result<KtlsStatus> {
        use std::os::fd::AsFd;
        self.handshake()?;
        if let Some(k) = &self.ktls {
            return Ok(k.status);
        }
        let rx_possible = self.rx.is_empty() && self.complete_record()?;
        let fd = fd.try_clone_to_owned()?;
        if crypto_core::ktls::enable_ulp(fd.as_fd()).is_err() {
            return Ok(KtlsStatus::default());
        }
        let tx = self.offload(fd.as_fd(), KtlsDirection::Tx)?;
        let rx = rx_possible && self.offload(fd.as_fd(), KtlsDirection::Rx)?;
        let status = KtlsStatus { tx, rx };
        if tx || rx {
            self.ktls = Some(Box::new(KtlsIo {
                fd,
                status,
                rbuf: Vec::new(),
                rpos: 0,
            }));
        }
        Ok(status)
    }

    /// Reads exactly what completes the partial record held by the
    /// connection (the kernel must start at a record boundary); `false` if
    /// that is not possible (the receiving direction then stays in user
    /// space).
    #[cfg(unix)]
    fn complete_record(&mut self) -> io::Result<bool> {
        loop {
            let gap = self.conn.ktls_record_boundary_gap();
            if gap == 0 {
                return Ok(true);
            }
            let Some(space) = self.conn.tls_read_buffer().and_then(|b| b.get_mut(..gap)) else {
                return Ok(false);
            };
            let n = loop {
                match self.io.read(space) {
                    Ok(n) => break n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(e),
                }
            };
            if n == 0 {
                return Err(truncated());
            }
            self.conn.commit_tls_read(n);
            let r = self.conn.process();
            self.flush_tls()?;
            r.map_err(tls_error)?;
        }
    }

    /// Hands `dir` to the kernel; `false` if the connection or the kernel
    /// refuses (nothing changed).
    #[cfg(unix)]
    fn offload(&mut self, fd: std::os::fd::BorrowedFd<'_>, dir: KtlsDirection) -> io::Result<bool> {
        use crypto_core::ktls::Direction;
        let Ok(keys) = self.conn.ktls_export(dir) else {
            return Ok(false);
        };
        let info = keys.crypto_info().map_err(tls_error)?;
        drop(keys);
        let d = match dir {
            KtlsDirection::Tx => Direction::Tx,
            KtlsDirection::Rx => Direction::Rx,
        };
        if crypto_core::ktls::set_crypto(fd, d, &info).is_err() {
            return Ok(false);
        }
        drop(info);
        // Nothing happened in between: the commit cannot fail; if it did, the
        // kernel would hold a key the connection no longer matches.
        self.conn.ktls_commit(dir).map_err(tls_error)?;
        Ok(true)
    }

    /// Kernel TLS: sends the queued handshake records and alerts, installs
    /// the queued sending keys, in order.
    #[cfg(unix)]
    fn flush_ktls(&mut self) -> io::Result<()> {
        use std::os::fd::AsFd;
        let Some(k) = self.ktls.as_ref().filter(|k| k.status.tx) else {
            return Ok(());
        };
        while let Some(ev) = self.conn.ktls_next_tx() {
            match ev {
                KtlsTx::Record { content_type, data } => {
                    let mut rest = data.as_slice();
                    while !rest.is_empty() {
                        let n = crypto_core::ktls::send_record(
                            k.fd.as_fd(),
                            content_type.to_u8(),
                            rest,
                        )?;
                        if n == 0 {
                            return Err(io::ErrorKind::WriteZero.into());
                        }
                        rest = rest.get(n..).unwrap_or_default();
                    }
                }
                KtlsTx::Rekey(keys) => {
                    let info = keys.crypto_info().map_err(tls_error)?;
                    drop(keys);
                    crypto_core::ktls::set_crypto(
                        k.fd.as_fd(),
                        crypto_core::ktls::Direction::Tx,
                        &info,
                    )?;
                }
            }
        }
        Ok(())
    }

    /// Kernel TLS: application data straight to the socket.
    #[cfg(unix)]
    fn write_ktls(&mut self, buf: &[u8]) -> io::Result<usize> {
        use std::os::fd::AsFd;
        self.flush_ktls()?;
        let n = match self.ktls.as_ref() {
            Some(k) => crypto_core::ktls::send_record(
                k.fd.as_fd(),
                crypto_core::ktls::RECORD_APPLICATION_DATA,
                buf,
            )?,
            None => return Err(io::Error::other("kernel TLS not enabled")),
        };
        self.conn.ktls_sent(n).map_err(tls_error)?;
        self.flush_ktls()?;
        Ok(n)
    }

    /// Kernel TLS: application data already received into the stream's
    /// buffer.
    #[cfg(unix)]
    fn ktls_buffered(&self) -> &[u8] {
        self.ktls
            .as_ref()
            .and_then(|k| k.rbuf.get(k.rpos..))
            .unwrap_or_default()
    }

    /// Kernel TLS: receives one read from the socket, into `direct` when it
    /// can hold a whole record, otherwise into the stream's buffer. Returns
    /// the application data bytes written to `direct`; `None` when the read
    /// went to the stream's buffer or carried another record (handed to the
    /// connection; key installed after a `KeyUpdate`).
    #[cfg(unix)]
    fn read_ktls(&mut self, direct: Option<&mut [u8]>) -> io::Result<Option<usize>> {
        use std::os::fd::AsFd;
        let Some(mut k) = self.ktls.take() else {
            return Err(io::Error::other("kernel TLS not enabled"));
        };
        let r = self.read_ktls_with(&mut k, direct);
        self.ktls = Some(k);
        let r = r?;
        // Answers (`KeyUpdate`, post-handshake authentication, alerts), then
        // the next receive key after a `KeyUpdate` received.
        self.flush_tls()?;
        if let Some(keys) = self.conn.take_ktls_rx_rekey()
            && let Some(k) = &self.ktls
        {
            let info = keys.crypto_info().map_err(tls_error)?;
            drop(keys);
            crypto_core::ktls::set_crypto(k.fd.as_fd(), crypto_core::ktls::Direction::Rx, &info)?;
        }
        r.map_or(Ok(None), |r| r.map(Some))
    }

    /// See [`Self::read_ktls`] (`k` taken out of the stream); the inner
    /// result is the data read, or the connection's verdict on a record the
    /// kernel refused or delivered.
    #[cfg(unix)]
    fn read_ktls_with(
        &mut self,
        k: &mut KtlsIo,
        direct: Option<&mut [u8]>,
    ) -> io::Result<Option<io::Result<usize>>> {
        use std::os::fd::AsFd;
        let (target, is_direct) = match direct.filter(|b| b.len() >= MAX_PLAINTEXT_LEN) {
            Some(b) => (b, true),
            None => {
                k.rbuf.clear();
                k.rbuf.resize(MAX_PLAINTEXT_LEN, 0);
                k.rpos = 0;
                (k.rbuf.as_mut_slice(), false)
            }
        };
        let got = crypto_core::ktls::recv_record(k.fd.as_fd(), target);
        let (typ, n) = match got {
            Ok(v) => v,
            Err(e) => {
                if !is_direct {
                    k.rbuf.clear();
                }
                let alert = match e.raw_os_error() {
                    Some(EBADMSG) => AlertDescription::BadRecordMac,
                    Some(EMSGSIZE) => AlertDescription::RecordOverflow,
                    _ => return Err(e),
                };
                let err = self.conn.ktls_receive_failed(alert);
                return Ok(Some(Err(tls_error(err))));
            }
        };
        if n == 0 {
            if !is_direct {
                k.rbuf.clear();
            }
            return Err(truncated());
        }
        if typ == crypto_core::ktls::RECORD_APPLICATION_DATA {
            if is_direct {
                return Ok(Some(Ok(n)));
            }
            k.rbuf.truncate(n);
            return Ok(None);
        }
        let verdict = self
            .conn
            .ktls_receive_record(typ, target.get(..n).unwrap_or_default());
        if !is_direct {
            k.rbuf.clear();
        }
        match verdict {
            Ok(()) => Ok(None),
            Err(e) => Ok(Some(Err(tls_error(e)))),
        }
    }

    /// Drives the handshake to completion.
    ///
    /// # Errors
    ///
    /// Transport error, TLS error (`InvalidData`), end of transport
    /// (`UnexpectedEof`), deferred operation without a driver.
    pub fn handshake(&mut self) -> io::Result<()> {
        while self.conn.is_handshaking() {
            self.flush_tls()?;
            if self.drive()? {
                continue;
            }
            if !self.read_some()? {
                return Err(truncated());
            }
        }
        self.flush_tls()
    }

    /// Sends `close_notify`.
    ///
    /// # Errors
    ///
    /// Transport error or failure to protect the alert.
    pub fn shutdown(&mut self) -> io::Result<()> {
        self.conn.close().map_err(tls_error)?;
        self.flush_tls()
    }

    /// Emits all pending bytes.
    fn flush_tls(&mut self) -> io::Result<()> {
        while self.conn.wants_write() {
            self.conn.append_tls(&mut self.tx);
            let r = self.io.write_all(&self.tx);
            self.tx.clear();
            r?;
        }
        #[cfg(unix)]
        self.flush_ktls()?;
        self.io.flush()
    }

    /// Completes a deferred operation; `false` if there is none.
    fn drive(&mut self) -> io::Result<bool> {
        let Some(op) = self.conn.pending_operation() else {
            return Ok(false);
        };
        let driver = self.driver.as_mut().ok_or_else(no_driver)?;
        let completion = driver(&op);
        let r = self.conn.complete_operation(completion);
        self.flush_tls()?;
        r.map_err(tls_error)?;
        Ok(true)
    }

    /// Reads and processes bytes from the transport; `false` at end of
    /// stream. The transport writes straight into the connection's input
    /// buffer when it lends it (no copy before decryption).
    fn read_some(&mut self) -> io::Result<bool> {
        if self.rx.is_empty()
            && let Some(space) = self.conn.tls_read_buffer()
        {
            if !space.is_empty() {
                let n = loop {
                    match self.io.read(space) {
                        Ok(n) => break n,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                        Err(e) => return Err(e),
                    }
                };
                if n == 0 {
                    return Ok(false);
                }
                self.conn.commit_tls_read(n);
            }
        } else if self.rx.is_empty() {
            self.rx.resize(IO_BUF, 0);
            let n = loop {
                match self.io.read(&mut self.rx) {
                    Ok(n) => break n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => {
                        self.rx.clear();
                        return Err(e);
                    }
                }
            };
            self.rx.truncate(n);
            if n == 0 {
                return Ok(false);
            }
        }
        if !self.rx.is_empty() {
            let k = self.conn.read_tls(&self.rx);
            self.rx.drain(..k);
        }
        let r = self.conn.process();
        self.flush_tls()?;
        r.map_err(tls_error)?;
        Ok(true)
    }
}

impl<C: Connection, T: Read + Write> Read for Stream<C, T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.handshake()?;
        loop {
            let n = self.conn.recv(buf);
            if n > 0 {
                return Ok(n);
            }
            #[cfg(unix)]
            if self.ktls_rx() {
                let held = self.ktls_buffered();
                if !held.is_empty() {
                    let n = held.len().min(buf.len());
                    if let (Some(d), Some(s)) = (buf.get_mut(..n), held.get(..n)) {
                        d.copy_from_slice(s);
                    }
                    if let Some(k) = self.ktls.as_mut() {
                        k.rpos += n;
                    }
                    return Ok(n);
                }
                if self.conn.peer_has_closed() {
                    return Ok(0);
                }
                if let Some(n) = self.read_ktls(Some(&mut *buf))? {
                    return Ok(n);
                }
                continue;
            }
            if self.conn.peer_has_closed() {
                return Ok(0);
            }
            if !self.read_some()? {
                return Err(truncated());
            }
        }
    }
}

/// Application data lent from where it was decrypted: `fill_buf` /
/// `consume` read without any copy into a caller's buffer.
impl<C: Connection, T: Read + Write> BufRead for Stream<C, T> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        self.handshake()?;
        #[cfg(unix)]
        if self.ktls_rx() {
            loop {
                if !self.conn.peek_plaintext().is_empty() {
                    return Ok(self.conn.peek_plaintext());
                }
                if !self.ktls_buffered().is_empty() {
                    return Ok(self.ktls_buffered());
                }
                if self.conn.peer_has_closed() {
                    return Ok(&[]);
                }
                self.read_ktls(None)?;
            }
        }
        while self.conn.peek_plaintext().is_empty() {
            if self.conn.peer_has_closed() {
                return Ok(&[]);
            }
            if !self.read_some()? {
                return Err(truncated());
            }
        }
        Ok(self.conn.peek_plaintext())
    }

    fn consume(&mut self, amt: usize) {
        #[cfg(unix)]
        if self.conn.peek_plaintext().is_empty()
            && let Some(k) = self.ktls.as_mut()
        {
            k.rpos = k.rpos.saturating_add(amt).min(k.rbuf.len());
            return;
        }
        self.conn.consume_plaintext(amt);
    }
}

impl<C: Connection, T: Read + Write> Write for Stream<C, T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.handshake()?;
        #[cfg(unix)]
        if self.ktls_status().tx {
            return self.write_ktls(buf);
        }
        self.conn.send(buf).map_err(tls_error)?;
        self.flush_tls()?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_tls()
    }
}

/// Minimal asynchronous transport (raw bytes).
///
/// Each method follows the usual `Poll` contract: `Pending` after
/// registering `cx.waker()`, to be woken when the operation can
/// make progress.
pub trait AsyncTransport {
    /// Reads at most `buf.len()` bytes; 0 at end of stream.
    ///
    /// # Errors
    ///
    /// Transport error.
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>>;
    /// Writes at most `buf.len()` bytes.
    ///
    /// # Errors
    ///
    /// Transport error.
    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>>;
    /// Flushes the transport buffers.
    ///
    /// # Errors
    ///
    /// Transport error.
    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
    /// Closes the write direction.
    ///
    /// # Errors
    ///
    /// Transport error.
    fn poll_close(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
}

/// Asynchronous driver for deferred operations (HSM, remote service).
pub trait OperationDriver: Send {
    /// Makes progress on `op`; `Ready` with its result when it is
    /// complete.
    fn poll_operation(
        &mut self,
        cx: &mut Context<'_>,
        op: &PendingOperation<'_>,
    ) -> Poll<Completion>;
}

/// Asynchronous TLS stream.
pub struct AsyncStream<C, T> {
    /// I/O-free connection.
    conn: C,
    /// Transport.
    io: T,
    /// Bytes read from the transport, not yet accepted by the connection.
    rx: Vec<u8>,
    /// Bytes to write to the transport (swapped with the connection's
    /// output buffer when empty: no copy).
    tx: Vec<u8>,
    /// Bytes of `tx` already written (partial writes: no shifting).
    tx_pos: usize,
    /// Driver for deferred operations.
    driver: Option<Box<dyn OperationDriver>>,
    /// `close_notify` already requested.
    closing: bool,
}

impl<C, T> core::fmt::Debug for AsyncStream<C, T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AsyncStream").finish_non_exhaustive()
    }
}

impl<C: Connection, T: AsyncTransport> AsyncStream<C, T> {
    /// Associates `conn` with the transport `io`.
    pub const fn new(conn: C, io: T) -> Self {
        Self {
            conn,
            io,
            rx: Vec::new(),
            tx: Vec::new(),
            tx_pos: 0,
            driver: None,
            closing: false,
        }
    }

    /// Completes deferred operations with `driver`.
    #[must_use]
    pub fn with_driver(mut self, driver: Box<dyn OperationDriver>) -> Self {
        self.driver = Some(driver);
        self
    }

    /// Connection.
    pub const fn connection(&self) -> &C {
        &self.conn
    }

    /// Connection (to complete a deferred operation, for example).
    pub const fn connection_mut(&mut self) -> &mut C {
        &mut self.conn
    }

    /// Separates connection and transport.
    pub fn into_parts(self) -> (C, T) {
        (self.conn, self.io)
    }

    /// Collects the bytes to emit from the connection.
    fn collect_tls(&mut self) {
        if self.conn.wants_write() {
            self.conn.append_tls(&mut self.tx);
        }
    }

    /// Emits all pending bytes.
    fn poll_flush_tls(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.collect_tls();
        while let Some(rest) = self.tx.get(self.tx_pos..).filter(|r| !r.is_empty()) {
            let n = ready!(self.io.poll_write(cx, rest))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.tx_pos += n.min(rest.len());
        }
        self.tx.clear();
        self.tx_pos = 0;
        self.io.poll_flush(cx)
    }

    /// TLS error: emits the alert on a best-effort basis (without waiting),
    /// then returns it.
    fn fail(&mut self, cx: &mut Context<'_>, e: Error) -> io::Error {
        let _ = self.poll_flush_tls(cx);
        tls_error(e)
    }

    /// Completes a deferred operation; `false` if there is none.
    fn poll_drive(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        let Some(op) = self.conn.pending_operation() else {
            return Poll::Ready(Ok(false));
        };
        let Some(driver) = self.driver.as_mut() else {
            return Poll::Ready(Err(no_driver()));
        };
        let completion = ready!(driver.poll_operation(cx, &op));
        match self.conn.complete_operation(completion) {
            Ok(()) => Poll::Ready(Ok(true)),
            Err(e) => Poll::Ready(Err(self.fail(cx, e))),
        }
    }

    /// Reads and processes bytes from the transport; `false` at end of stream.
    fn poll_read_some(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        if self.rx.is_empty()
            && let Some(space) = self.conn.tls_read_buffer()
        {
            if !space.is_empty() {
                let n = ready!(self.io.poll_read(cx, space))?;
                if n == 0 {
                    return Poll::Ready(Ok(false));
                }
                self.conn.commit_tls_read(n);
            }
        } else if self.rx.is_empty() {
            self.rx.resize(IO_BUF, 0);
            let r = self.io.poll_read(cx, &mut self.rx);
            let n = match r {
                Poll::Ready(Ok(n)) => n,
                other => {
                    self.rx.clear();
                    return other.map_ok(|_| true);
                }
            };
            self.rx.truncate(n);
            if n == 0 {
                return Poll::Ready(Ok(false));
            }
        }
        if !self.rx.is_empty() {
            let k = self.conn.read_tls(&self.rx);
            self.rx.drain(..k);
        }
        match self.conn.process() {
            Ok(()) => Poll::Ready(Ok(true)),
            Err(e) => Poll::Ready(Err(self.fail(cx, e))),
        }
    }

    /// Advances the handshake to completion.
    ///
    /// # Errors
    ///
    /// Like [`Stream::handshake`].
    pub fn poll_handshake(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.conn.is_handshaking() {
            ready!(self.poll_flush_tls(cx))?;
            if ready!(self.poll_drive(cx))? {
                continue;
            }
            if !ready!(self.poll_read_some(cx))? {
                return Poll::Ready(Err(truncated()));
            }
        }
        self.poll_flush_tls(cx)
    }

    /// Reads application data; 0 after `close_notify`.
    ///
    /// # Errors
    ///
    /// Like [`Stream`] (`Read`).
    pub fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(self.poll_handshake(cx))?;
        loop {
            let n = self.conn.recv(buf);
            if n > 0 {
                return Poll::Ready(Ok(n));
            }
            if self.conn.peer_has_closed() {
                return Poll::Ready(Ok(0));
            }
            // Possible responses (KeyUpdate): emitted without waiting.
            if let Poll::Ready(Err(e)) = self.poll_flush_tls(cx) {
                return Poll::Ready(Err(e));
            }
            if !ready!(self.poll_read_some(cx))? {
                return Poll::Ready(Err(truncated()));
            }
        }
    }

    /// Sends the whole of `buf` (encrypted into the send buffer, then
    /// emitted on a best-effort basis).
    ///
    /// # Errors
    ///
    /// Like [`Stream`] (`Write`).
    pub fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        ready!(self.poll_handshake(cx))?;
        if !self.tx.is_empty() {
            ready!(self.poll_flush_tls(cx))?;
        }
        if let Err(e) = self.conn.send(buf) {
            return Poll::Ready(Err(self.fail(cx, e)));
        }
        if let Poll::Ready(Err(e)) = self.poll_flush_tls(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(buf.len()))
    }

    /// Emits everything pending.
    ///
    /// # Errors
    ///
    /// Transport error.
    pub fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush_tls(cx)
    }

    /// Sends `close_notify` then closes the transport for writing.
    ///
    /// # Errors
    ///
    /// Transport error or failure to protect the alert.
    pub fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.closing {
            self.conn.close().map_err(tls_error)?;
            self.closing = true;
        }
        ready!(self.poll_flush_tls(cx))?;
        self.io.poll_close(cx)
    }

    /// Drives the handshake to completion.
    ///
    /// # Errors
    ///
    /// Like [`Self::poll_handshake`].
    pub async fn handshake(&mut self) -> io::Result<()> {
        core::future::poll_fn(|cx| self.poll_handshake(cx)).await
    }

    /// Reads application data.
    ///
    /// # Errors
    ///
    /// Like [`Self::poll_read`].
    pub async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        core::future::poll_fn(|cx| self.poll_read(cx, buf)).await
    }

    /// Sends the whole of `buf` and emits it.
    ///
    /// # Errors
    ///
    /// Like [`Self::poll_write`].
    pub async fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        core::future::poll_fn(|cx| self.poll_write(cx, buf)).await?;
        core::future::poll_fn(|cx| self.poll_flush(cx)).await
    }

    /// Sends `close_notify` and closes the transport for writing.
    ///
    /// # Errors
    ///
    /// Like [`Self::poll_shutdown`].
    pub async fn shutdown(&mut self) -> io::Result<()> {
        core::future::poll_fn(|cx| self.poll_shutdown(cx)).await
    }
}
