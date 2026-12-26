//! Blocking and asynchronous TLS streams.
//!
//! - [`TlsStream`]: over any blocking `std::io::Read + Write` transport
//!   (`TcpStream`, `UnixStream`…); implements `Read`, `BufRead` (decrypted
//!   data lent without copy) and `Write` itself.
//! - [`AsyncTlsStream`]: over the minimal [`AsyncTransport`] trait
//!   (`core::task::Poll`), with no executor dependency: a few lines of glue
//!   adapt any runtime's socket type.
//!
//! Both drive the I/O-free connections of [`crate::conn`] with `tls-proto`'s
//! adapters. An end of the transport without `close_notify` is an error
//! ([`ErrorKind::Io`](crate::ErrorKind::Io), possible truncation), never a
//! normal end of data. TLS failures surface as `std::io::Error`s from the
//! `Read` / `Write` implementations; [`Error::from`] restores their
//! category.
//!
//! [`TlsStream::enable_ktls`] hands the record protection of an established
//! TCP connection to Linux kernel TLS (opt-in, decisions.md §1.38).
//!
//! Validation: `tests/loopback.rs` (TCP sockets and threads, minimal
//! executor), `tests/openssl_interop.rs`, `tests/ktls.rs` (skipped without
//! the kernel `tls` module).

use crate::config::{ClientConfig, ServerConfig};
use crate::conn::{ClientConnection, Connection, Driver, ServerConnection, Session};
use crate::error::{Error, Result};
use crate::info::ConnectionInfo;
use core::task::{Context, Poll};
use std::io::{self, BufRead, Read, Write};

/// Blocking TLS stream over the transport `T`.
pub struct TlsStream<T> {
    /// Stream adapter of the TLS stack.
    inner: tls_proto::stream::Stream<Driver, T>,
}

impl<T> core::fmt::Debug for TlsStream<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TlsStream").finish_non_exhaustive()
    }
}

impl<T: Read + Write> TlsStream<T> {
    /// Connects to `server_name` over `transport` and completes the
    /// handshake (server chain and name verified).
    ///
    /// # Errors
    ///
    /// Invalid server name, transport error, handshake failure (for example
    /// [`ErrorKind::Certificate`](crate::ErrorKind::Certificate)).
    pub fn connect(config: &ClientConfig, server_name: &str, transport: T) -> Result<Self> {
        Self::handshake_with(
            Connection::Client(ClientConnection::new(config, server_name)?),
            transport,
        )
    }

    /// Like [`Self::connect`], offering to resume `session`.
    ///
    /// # Errors
    ///
    /// As [`Self::connect`].
    pub fn connect_with_session(
        config: &ClientConfig,
        server_name: &str,
        session: Session,
        transport: T,
    ) -> Result<Self> {
        Self::handshake_with(
            Connection::Client(ClientConnection::resume(config, server_name, session)?),
            transport,
        )
    }

    /// **Experimental, no semver promise** (draft-ietf-tls-trust-anchor-ids-08
    /// §5.6): like [`Self::connect`] over a transport opened by
    /// `open_transport`; when the handshake fails with a connection error
    /// or an untrusted certificate and the server listed a trust anchor ID
    /// the client trusts, retries **once** over a new transport, requesting
    /// only that ID (see
    /// [`ClientConnection::experimental_trust_anchor_retry`]). The
    /// application opens the transports; nothing is retried without the
    /// trust anchor IDs of
    /// [`crate::ClientConfigBuilder::experimental_merkle_tree_trust`].
    ///
    /// # Errors
    ///
    /// As [`Self::connect`] (the first error when no retry is possible,
    /// otherwise the retry's), or the transport opener's error.
    #[doc(hidden)]
    pub fn experimental_connect_with_trust_anchor_retry(
        config: &ClientConfig,
        server_name: &str,
        mut open_transport: impl FnMut() -> io::Result<T>,
    ) -> Result<Self> {
        let connection = Connection::Client(ClientConnection::new(config, server_name)?);
        let strict = connection.strict_profile();
        let mut s = Self {
            inner: tls_proto::stream::Stream::new(Driver(connection), open_transport()?),
        };
        let Err(e) = s.inner.handshake() else {
            return Ok(s);
        };
        let error = Error::from(e).under_profile(strict);
        let retry = s.connection().as_client().and_then(|c| {
            crate::experimental::retry_allowed(&error, c.inner.refused_merkle_tree_certificate())
                .then(|| c.experimental_trust_anchor_retry(config))
                .flatten()
        });
        match retry {
            Some(retry) => Self::connect(&retry, server_name, open_transport()?),
            None => Err(error),
        }
    }

    /// Accepts a client over `transport` and completes the handshake.
    ///
    /// # Errors
    ///
    /// Transport error, handshake failure (for example a client without the
    /// required certificate: [`ErrorKind::Certificate`](crate::ErrorKind::Certificate)).
    pub fn accept(config: &ServerConfig, transport: T) -> Result<Self> {
        Self::handshake_with(Connection::Server(ServerConnection::new(config)), transport)
    }

    /// Wraps an I/O-free connection (possibly with queued early data) and
    /// completes its handshake over `transport`.
    ///
    /// # Errors
    ///
    /// As [`Self::connect`].
    pub fn handshake_with(connection: Connection, transport: T) -> Result<Self> {
        let strict = connection.strict_profile();
        let mut s = Self {
            inner: tls_proto::stream::Stream::new(Driver(connection), transport),
        };
        s.inner
            .handshake()
            .map_err(|e| Error::from(e).under_profile(strict))?;
        Ok(s)
    }

    /// The connection (negotiated parameters, peer certificates…).
    pub const fn connection(&self) -> &Connection {
        &self.inner.connection().0
    }

    /// Snapshot of the negotiated parameters (no secret).
    #[must_use]
    pub fn info(&self) -> ConnectionInfo {
        self.connection().info()
    }

    /// The connection, mutably (to take sessions or update keys).
    pub const fn connection_mut(&mut self) -> &mut Connection {
        &mut self.inner.connection_mut().0
    }

    /// Removes the sessions received so far (client side; always empty on
    /// the server side). TLS 1.3 tickets arrive with the first data read.
    pub fn take_sessions(&mut self) -> Vec<Session> {
        self.connection_mut()
            .as_client_mut()
            .map(ClientConnection::take_sessions)
            .unwrap_or_default()
    }

    /// The transport.
    pub const fn transport_mut(&mut self) -> &mut T {
        self.inner.transport_mut()
    }

    /// Sends `close_notify` (the transport stays open).
    ///
    /// # Errors
    ///
    /// Transport error or failure to protect the alert.
    pub fn shutdown(&mut self) -> Result<()> {
        Ok(self.inner.shutdown()?)
    }

    /// Separates the connection and the transport. Directions handed to
    /// the kernel by [`TlsStream::enable_ktls`] stay there.
    pub fn into_parts(self) -> (Connection, T) {
        let (d, t) = self.inner.into_parts();
        (d.0, t)
    }

    /// Directions handed to Linux kernel TLS by [`TlsStream::enable_ktls`].
    #[must_use]
    pub fn kernel_tls(&self) -> KernelTls {
        let s = self.inner.ktls_status();
        KernelTls {
            send: s.tx,
            receive: s.rx,
        }
    }
}

/// Directions of a [`TlsStream`] whose record protection is done by Linux
/// kernel TLS (decisions.md §1.38).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct KernelTls {
    /// Sending: the kernel seals the records.
    pub send: bool,
    /// Receiving: the kernel opens the records.
    pub receive: bool,
}

#[cfg(unix)]
impl<T: Read + Write + std::os::fd::AsFd> TlsStream<T> {
    /// **Opt-in**: hands the record protection of the established
    /// connection to Linux kernel TLS (`setsockopt(TCP_ULP, "tls")`,
    /// `TLS_TX` / `TLS_RX`), direction by direction, for AES-128-GCM,
    /// AES-256-GCM and ChaCha20-Poly1305 in TLS 1.3 and TLS 1.2; the
    /// transport must be a connected TCP socket in blocking mode. Returns the
    /// directions offloaded: none when the kernel has no `tls` module (it is
    /// loaded with `modprobe tls`, which needs `CAP_NET_ADMIN`), on other
    /// systems, or when the connection cannot be handed over exactly (record
    /// size limit below 2^14 bytes for sending, data not processed yet), in
    /// which case the stream simply keeps working in user space.
    ///
    /// After the offload, reading and writing work as before (session
    /// tickets, key updates in both directions with the kernel rekeyed,
    /// post-handshake messages, `close_notify`); the keys handed to the kernel
    /// are wiped from user space. TLS 1.3 key updates need Linux 6.14 or
    /// later (an older kernel refuses the new key: the connection fails).
    ///
    /// # Errors
    ///
    /// Handshake or transport error; a failure after the kernel took a key
    /// (the connection is then unusable).
    pub fn enable_ktls(&mut self) -> Result<KernelTls> {
        use std::os::fd::AsFd;
        let fd = self.inner.transport_mut().as_fd().try_clone_to_owned()?;
        let s = self.inner.enable_ktls(fd.as_fd())?;
        Ok(KernelTls {
            send: s.tx,
            receive: s.rx,
        })
    }
}

impl<T: Read + Write> Read for TlsStream<T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

/// Zero-copy reading: `fill_buf` lends the decrypted application data from
/// where its record was decrypted, `consume` releases it (an end of the
/// transport without `close_notify` is an error, as with `read`).
impl<T: Read + Write> BufRead for TlsStream<T> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        self.inner.fill_buf()
    }

    fn consume(&mut self, amt: usize) {
        self.inner.consume(amt);
    }
}

impl<T: Read + Write> Write for TlsStream<T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Minimal asynchronous byte transport.
///
/// Each method follows the usual `Poll` contract: return `Pending` after
/// arranging for `cx.waker()` to be woken when progress is possible.
pub trait AsyncTransport {
    /// Reads at most `buf.len()` bytes; 0 at end of stream.
    ///
    /// # Errors
    ///
    /// Transport error.
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>>;
    /// Writes at most `buf.len()` bytes; returns how many.
    ///
    /// # Errors
    ///
    /// Transport error.
    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>>;
    /// Flushes buffered bytes.
    ///
    /// # Errors
    ///
    /// Transport error.
    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
    /// Closes the writing direction.
    ///
    /// # Errors
    ///
    /// Transport error.
    fn poll_close(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
}

/// Adapts an [`AsyncTransport`] to the core's trait (private type).
struct Transport<T>(T);

impl<T: AsyncTransport> tls_proto::stream::AsyncTransport for Transport<T> {
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        self.0.poll_read(cx, buf)
    }
    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.0.poll_write(cx, buf)
    }
    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.poll_flush(cx)
    }
    fn poll_close(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.poll_close(cx)
    }
}

/// Asynchronous TLS stream over the transport `T`.
///
/// Created without I/O; the handshake runs on the first operation, or
/// explicitly with [`Self::handshake`].
pub struct AsyncTlsStream<T> {
    /// Stream adapter of the TLS stack.
    inner: tls_proto::stream::AsyncStream<Driver, Transport<T>>,
}

impl<T> core::fmt::Debug for AsyncTlsStream<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AsyncTlsStream").finish_non_exhaustive()
    }
}

impl<T: AsyncTransport> AsyncTlsStream<T> {
    /// Client stream to `server_name` over `transport`.
    ///
    /// # Errors
    ///
    /// Invalid server name; random generator failure.
    pub fn connect(config: &ClientConfig, server_name: &str, transport: T) -> Result<Self> {
        Ok(Self::new(
            Connection::Client(ClientConnection::new(config, server_name)?),
            transport,
        ))
    }

    /// Server stream over `transport`.
    pub fn accept(config: &ServerConfig, transport: T) -> Self {
        Self::new(Connection::Server(ServerConnection::new(config)), transport)
    }

    /// Wraps an I/O-free connection.
    pub fn new(connection: Connection, transport: T) -> Self {
        Self {
            inner: tls_proto::stream::AsyncStream::new(Driver(connection), Transport(transport)),
        }
    }

    /// The connection (negotiated parameters, peer certificates…).
    pub const fn connection(&self) -> &Connection {
        &self.inner.connection().0
    }

    /// Snapshot of the negotiated parameters (no secret).
    #[must_use]
    pub fn info(&self) -> ConnectionInfo {
        self.connection().info()
    }

    /// Error of an operation that may have driven the handshake.
    fn error(&self, e: io::Error) -> Error {
        Error::from(e).under_profile(self.connection().strict_profile())
    }

    /// The connection, mutably.
    pub const fn connection_mut(&mut self) -> &mut Connection {
        &mut self.inner.connection_mut().0
    }

    /// Separates the connection and the transport.
    pub fn into_parts(self) -> (Connection, T) {
        let (d, t) = self.inner.into_parts();
        (d.0, t.0)
    }

    /// Advances the handshake.
    ///
    /// # Errors
    ///
    /// Transport error, handshake failure.
    pub fn poll_handshake(&mut self, cx: &mut Context<'_>) -> Poll<Result<()>> {
        let r = self.inner.poll_handshake(cx);
        r.map_err(|e| self.error(e))
    }

    /// Reads application data; 0 after the peer's `close_notify`.
    ///
    /// # Errors
    ///
    /// Transport error, TLS failure, end of transport without
    /// `close_notify`.
    pub fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<Result<usize>> {
        let r = self.inner.poll_read(cx, buf);
        r.map_err(|e| self.error(e))
    }

    /// Encrypts all of `buf` and starts sending it.
    ///
    /// # Errors
    ///
    /// Transport error, TLS failure.
    pub fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<Result<usize>> {
        let r = self.inner.poll_write(cx, buf);
        r.map_err(|e| self.error(e))
    }

    /// Sends everything pending.
    ///
    /// # Errors
    ///
    /// Transport error.
    pub fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<Result<()>> {
        let r = self.inner.poll_flush(cx);
        r.map_err(|e| self.error(e))
    }

    /// Sends `close_notify`, then closes the transport for writing.
    ///
    /// # Errors
    ///
    /// Transport error or failure to protect the alert.
    pub fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<Result<()>> {
        let r = self.inner.poll_shutdown(cx);
        r.map_err(|e| self.error(e))
    }

    /// Completes the handshake.
    ///
    /// # Errors
    ///
    /// As [`Self::poll_handshake`].
    pub async fn handshake(&mut self) -> Result<()> {
        core::future::poll_fn(|cx| self.poll_handshake(cx)).await
    }

    /// Reads application data.
    ///
    /// # Errors
    ///
    /// As [`Self::poll_read`].
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        core::future::poll_fn(|cx| self.poll_read(cx, buf)).await
    }

    /// Sends all of `buf`.
    ///
    /// # Errors
    ///
    /// As [`Self::poll_write`].
    pub async fn write_all(&mut self, buf: &[u8]) -> Result<()> {
        core::future::poll_fn(|cx| self.poll_write(cx, buf)).await?;
        core::future::poll_fn(|cx| self.poll_flush(cx)).await
    }

    /// Sends `close_notify` and closes the transport for writing.
    ///
    /// # Errors
    ///
    /// As [`Self::poll_shutdown`].
    pub async fn shutdown(&mut self) -> Result<()> {
        core::future::poll_fn(|cx| self.poll_shutdown(cx)).await
    }
}
