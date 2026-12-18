//! Stream adapters: blocking (Unix socket pair, one thread per
//! side, synchronous driver for a deferred verification) and asynchronous
//! (in-memory pipe, minimal dependency-free executor, asynchronous
//! driver for a deferred signature).

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    missing_docs
)]

mod common;

use common::{Ca, Kind};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::future::Future;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use tls_proto::Error;
use tls_proto::client::ClientConnection;
use tls_proto::config::{ClientConfig, ServerConfig};
use tls_proto::server::ServerConnection;
use tls_proto::sign::{CertifiedKey, SigningKey, SingleCert};
use tls_proto::sigs::SignatureScheme;
use tls_proto::step::{Completion, PendingOperation, Step};
use tls_proto::stream::{AsyncStream, AsyncTransport, OperationDriver, Stream};
use tls_proto::verify::{ServerCertVerifier, WebPkiVerifier};

const HOST: &str = "serveur.example";

struct LaterVerifier;
impl ServerCertVerifier for LaterVerifier {
    fn verify_server_cert(
        &self,
        _: &[u8],
        _: &[&[u8]],
        _: &str,
        _: Option<&[u8]>,
    ) -> Result<Step<()>, Error> {
        Ok(Step::Deferred)
    }
}

#[test]
fn blocking_streams_over_unix_sockets() {
    let ca = Ca::new("Test CA");
    let cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let sc = Arc::new(ServerConfig::new(Arc::new(SingleCert(cert))));
    let cc = Arc::new(ClientConfig::new(Arc::new(LaterVerifier)));
    let verifier = WebPkiVerifier::new(ca.store());
    let (a, b) = UnixStream::pair().unwrap();

    let server = std::thread::spawn(move || {
        let mut s = Stream::new(ServerConnection::new(sc), b);
        let mut buf = vec![0u8; 50_000];
        s.read_exact(&mut buf).unwrap();
        s.write_all(&buf).unwrap();
        // Clean end: client close_notify.
        assert_eq!(s.read(&mut buf).unwrap(), 0);
        s.shutdown().unwrap();
    });

    let driver = Box::new(move |op: &PendingOperation<'_>| match op {
        PendingOperation::VerifyServerCertificate {
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
        } => Completion::Verified(
            verifier
                .verify_server_cert(end_entity, intermediates, server_name, *ocsp_response)
                .map(|_| ()),
        ),
        _ => Completion::Verified(Err(Error::internal("unexpected"))),
    });
    let mut c = Stream::new(ClientConnection::new(cc, HOST).unwrap(), a).with_driver(driver);
    c.handshake().unwrap();
    assert!(!c.connection().is_handshaking());
    let data: Vec<u8> = (0..50_000u32).map(|i| (i % 251) as u8).collect();
    c.write_all(&data).unwrap();
    let mut back = vec![0u8; data.len()];
    c.read_exact(&mut back).unwrap();
    assert_eq!(back, data);
    c.shutdown().unwrap();
    assert_eq!(c.read(&mut back).unwrap(), 0);
    server.join().unwrap();
}

#[test]
fn blocking_stream_without_driver_reports_pending_operation() {
    let ca = Ca::new("Test CA");
    let cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let sc = Arc::new(ServerConfig::new(Arc::new(SingleCert(cert))));
    let cc = Arc::new(ClientConfig::new(Arc::new(LaterVerifier)));
    let (a, b) = UnixStream::pair().unwrap();
    let server = std::thread::spawn(move || {
        let mut s = Stream::new(ServerConnection::new(sc), b);
        // The client gives up: end of transport without close_notify.
        let e = s.handshake().unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof);
    });
    let mut c = Stream::new(ClientConnection::new(cc, HOST).unwrap(), a);
    let e = c.handshake().unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::Other);
    assert!(c.connection().pending_operation().is_some());
    drop(c);
    server.join().unwrap();
}

/// One direction of an in-memory pipe.
#[derive(Default)]
struct Pipe {
    data: VecDeque<u8>,
    closed: bool,
}

/// Endpoint: reads from `rx`, writes to `tx`.
struct End {
    rx: Rc<RefCell<Pipe>>,
    tx: Rc<RefCell<Pipe>>,
}

fn duplex() -> (End, End) {
    let x = Rc::new(RefCell::new(Pipe::default()));
    let y = Rc::new(RefCell::new(Pipe::default()));
    (
        End {
            rx: Rc::clone(&x),
            tx: Rc::clone(&y),
        },
        End { rx: y, tx: x },
    )
}

impl AsyncTransport for End {
    fn poll_read(&mut self, _: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let mut p = self.rx.borrow_mut();
        if p.data.is_empty() {
            return if p.closed {
                Poll::Ready(Ok(0))
            } else {
                Poll::Pending
            };
        }
        // Deliberately short reads (chunks of 1000 bytes).
        let n = buf.len().min(p.data.len()).min(1000);
        for (d, s) in buf.iter_mut().zip(p.data.drain(..n)) {
            *d = s;
        }
        Poll::Ready(Ok(n))
    }
    fn poll_write(&mut self, _: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        // Partial writes as well.
        let n = buf.len().min(3000);
        self.tx.borrow_mut().data.extend(&buf[..n]);
        Poll::Ready(Ok(n))
    }
    fn poll_flush(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_close(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.tx.borrow_mut().closed = true;
        Poll::Ready(Ok(()))
    }
}

/// Minimal executor: polls both tasks until they finish.
fn run_both(mut a: Pin<Box<dyn Future<Output = ()>>>, mut b: Pin<Box<dyn Future<Output = ()>>>) {
    let mut cx = Context::from_waker(Waker::noop());
    let (mut da, mut db) = (false, false);
    for _ in 0..100_000 {
        if !da {
            da = a.as_mut().poll(&mut cx).is_ready();
        }
        if !db {
            db = b.as_mut().poll(&mut cx).is_ready();
        }
        if da && db {
            return;
        }
    }
    panic!("tasks stuck");
}

/// Key that always defers.
struct LaterKey(Arc<CertifiedKey>);
impl SigningKey for LaterKey {
    fn schemes(&self) -> &[SignatureScheme] {
        self.0.key().schemes()
    }
    fn sign(&self, _: SignatureScheme, _: &[u8]) -> Result<Step<Vec<u8>>, Error> {
        Ok(Step::Deferred)
    }
}

/// Asynchronous "HSM": answers on the third poll.
struct SlowHsm {
    key: Arc<CertifiedKey>,
    polls: u32,
}
impl OperationDriver for SlowHsm {
    fn poll_operation(
        &mut self,
        _: &mut Context<'_>,
        op: &PendingOperation<'_>,
    ) -> Poll<Completion> {
        self.polls += 1;
        if self.polls < 3 {
            return Poll::Pending;
        }
        match op {
            PendingOperation::Sign { scheme, message } => Poll::Ready(Completion::Signed(
                match self.key.key().sign(*scheme, message) {
                    Ok(Step::Ready(s)) => Ok(s),
                    _ => Err(Error::internal("hsm")),
                },
            )),
            _ => Poll::Ready(Completion::Signed(Err(Error::internal("unexpected")))),
        }
    }
}

#[test]
fn async_streams_with_deferred_signature() {
    let ca = Ca::new("Test CA");
    let real = ca.certified(Kind::Ed25519, &format!("DNS:{HOST}"), "serverAuth");
    let later = Arc::new(
        CertifiedKey::new(real.chain().to_vec(), Arc::new(LaterKey(Arc::clone(&real)))).unwrap(),
    );
    let sc = Arc::new(ServerConfig::new(Arc::new(SingleCert(later))));
    let cc = Arc::new(ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store()))));
    let (ea, eb) = duplex();
    let result = Rc::new(RefCell::new(Vec::new()));

    let mut s = AsyncStream::new(ServerConnection::new(sc), eb).with_driver(Box::new(SlowHsm {
        key: real,
        polls: 0,
    }));
    let server = async move {
        let mut buf = vec![0u8; 70_000];
        let mut got = 0;
        while got < buf.len() {
            let n = s.read(&mut buf[got..]).await.unwrap();
            assert!(n > 0);
            got += n;
        }
        s.write_all(&buf).await.unwrap();
        assert_eq!(s.read(&mut buf).await.unwrap(), 0);
        s.shutdown().await.unwrap();
    };
    let mut c = AsyncStream::new(ClientConnection::new(cc, HOST).unwrap(), ea);
    let out = Rc::clone(&result);
    let client = async move {
        c.handshake().await.unwrap();
        let data: Vec<u8> = (0..70_000u32).map(|i| (i % 253) as u8).collect();
        c.write_all(&data).await.unwrap();
        let mut back = vec![0u8; data.len()];
        let mut got = 0;
        while got < back.len() {
            got += c.read(&mut back[got..]).await.unwrap();
        }
        assert_eq!(back, data);
        c.shutdown().await.unwrap();
        let mut end = [0u8; 1];
        assert_eq!(c.read(&mut end).await.unwrap(), 0);
        out.borrow_mut().push("fini");
    };
    run_both(Box::pin(client), Box::pin(server));
    assert_eq!(*result.borrow(), ["fini"]);
}
