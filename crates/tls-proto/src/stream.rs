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
use crate::record::{HEADER_LEN, MAX_CIPHERTEXT_LEN_TLS13};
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
}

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

    /// Separates connection and transport.
    pub fn into_parts(self) -> (C, T) {
        (self.conn, self.io)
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
        self.conn.consume_plaintext(amt);
    }
}

impl<C: Connection, T: Read + Write> Write for Stream<C, T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.handshake()?;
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
