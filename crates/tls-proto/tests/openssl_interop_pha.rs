//! Post-handshake client authentication against OpenSSL 4.x (decisions.md
//! §1.28):
//!
//! - OpenTLS client ↔ `s_server` (no certificate requested during the
//!   handshake; `c` typed on its standard input sends the post-handshake
//!   `CertificateRequest`);
//! - `s_client -enable_pha` (with and without certificate) ↔ OpenTLS
//!   server ([`ServerConnection::request_client_auth`]);
//! - `s_client -enable_pha -sess_out` ↔ OpenTLS server issuing tickets:
//!   two after the handshake, two more after the answer (as OpenSSL,
//!   decisions.md §1.29), the last one resumed by `s_client -sess_in` with
//!   the client certificate obtained by the post-handshake authentication.
//!
//! Ephemeral keys and certificates in a temporary directory removed at the
//! end. Skipped if `openssl` 4.x is missing.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    missing_docs
)]

mod common;

use common::{Ca, Kind};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tls_proto::Error;
use tls_proto::client::ClientConnection;
use tls_proto::config::{ClientConfig, ServerConfig};
use tls_proto::server::ServerConnection;
use tls_proto::sign::SingleCert;
use tls_proto::ticket::AeadTicketer;
use tls_proto::verify::WebPkiVerifier;

const HOST: &str = "serveur.example";

fn have_openssl() -> bool {
    Command::new("openssl")
        .arg("version")
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).starts_with("OpenSSL 4"))
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "opentls-interop-pha-{tag}-{}-{:?}",
            std::process::id(),
            Instant::now()
        ));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn write_identity(ca: &Ca, dir: &TempDir, tag: &str, san: &str, eku: &str) -> (PathBuf, PathBuf) {
    let (x, k) = ca.issue(Kind::P256, san, eku, (-60, 86_400));
    let cert = dir.path(&format!("{tag}.pem"));
    let key = dir.path(&format!("{tag}.key"));
    std::fs::write(&cert, x.to_pem().unwrap()).unwrap();
    std::fs::write(&key, k.to_pem().unwrap().expose_secret()).unwrap();
    (cert, key)
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct Proc(Child);

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn connect_retry(port: u16) -> TcpStream {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match TcpStream::connect(("127.0.0.1", port)) {
            Ok(s) => return s,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => panic!("s_server unreachable: {e}"),
        }
    }
}

trait Conn {
    fn read_tls(&mut self, d: &[u8]) -> usize;
    fn process(&mut self) -> Result<(), Error>;
    fn take_tls(&mut self) -> Vec<u8>;
}

macro_rules! conn {
    ($t:ty) => {
        impl Conn for $t {
            fn read_tls(&mut self, d: &[u8]) -> usize {
                <$t>::read_tls(self, d)
            }
            fn process(&mut self) -> Result<(), Error> {
                <$t>::process(self)
            }
            fn take_tls(&mut self) -> Vec<u8> {
                <$t>::take_tls(self)
            }
        }
    };
}
conn!(ClientConnection);
conn!(ServerConnection);

fn flush(c: &mut dyn Conn, sock: &mut TcpStream) {
    let out = c.take_tls();
    if !out.is_empty() {
        sock.write_all(&out).unwrap();
    }
}

/// Reads once from the network (bounded wait) and processes; `false` at
/// end of stream or timeout.
fn pull(c: &mut dyn Conn, sock: &mut TcpStream) -> Result<bool, Error> {
    let mut buf = [0u8; 16_384];
    let n = sock.read(&mut buf).unwrap_or(0);
    if n == 0 {
        return Ok(false);
    }
    let mut off = 0;
    while off < n {
        off += c.read_tls(&buf[off..n]);
        c.process()?;
    }
    flush(c, sock);
    Ok(true)
}

#[test]
fn opentls_client_answers_openssl_server() {
    if !have_openssl() {
        eprintln!("openssl 4.x missing: test skipped");
        return;
    }
    let ca = Ca::new("PHA CA");
    let dir = TempDir::new("client");
    let (scert, skey) = write_identity(&ca, &dir, "server", &format!("DNS:{HOST}"), "serverAuth");
    let ca_pem = dir.path("ca.pem");
    std::fs::write(&ca_pem, ca.cert.to_pem().unwrap()).unwrap();
    let port = free_port();
    // No -verify: no CertificateRequest during the handshake; "c" asks
    // after it (SSL_verify_client_post_handshake + SSL_do_handshake).
    let mut child = Proc(
        Command::new("openssl")
            .args(["s_server", "-tls1_3", "-naccept", "1"])
            .arg("-accept")
            .arg(format!("127.0.0.1:{port}"))
            .arg("-cert")
            .arg(&scert)
            .arg("-key")
            .arg(&skey)
            .arg("-CAfile")
            .arg(&ca_pem)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let id = ca.certified(Kind::Ed25519, "DNS:client.example", "clientAuth");
    let cc = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())))
        .with_post_handshake_auth()
        .with_client_auth(id);
    let mut c = ClientConnection::new(Arc::new(cc), HOST).unwrap();
    let mut sock = connect_retry(port);
    sock.set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    flush(&mut c, &mut sock);
    let deadline = Instant::now() + Duration::from_secs(10);
    while c.is_handshaking() && Instant::now() < deadline {
        let _ = pull(&mut c, &mut sock).unwrap();
    }
    assert!(!c.is_handshaking());
    assert!(
        c.local_signature_scheme().is_none(),
        "no in-handshake request"
    );
    // Give s_server time to reach its I/O loop, then ask for the certificate.
    std::thread::sleep(Duration::from_millis(300));
    let stdin = child.0.stdin.as_mut().unwrap();
    stdin.write_all(b"c\n").unwrap();
    stdin.flush().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while c.local_signature_scheme().is_none() && Instant::now() < deadline {
        let _ = pull(&mut c, &mut sock).unwrap();
    }
    assert!(c.local_signature_scheme().is_some(), "request answered");
    c.send(b"after pha\n").unwrap();
    flush(&mut c, &mut sock);
    std::thread::sleep(Duration::from_millis(500));
    let _ = c.close();
    flush(&mut c, &mut sock);
    drop(sock);
    std::thread::sleep(Duration::from_millis(300));
    let _ = child.0.kill();
    let mut out = String::new();
    child
        .0
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    // The request left (SSL_do_handshake) and the answer was accepted:
    // s_server (SSL_VERIFY_PEER after "c") then reads the data that follows.
    assert!(
        out.contains("SSL_do_handshake -> 1"),
        "s_server output: {out}"
    );
    assert!(out.contains("after pha"), "s_server output: {out}");
}

/// OpenTLS server with `s_client -enable_pha` (`with_cert`: client
/// certificate given); returns the number of client certificates seen.
fn s_client_answers(with_cert: bool) -> usize {
    let ca = Ca::new("PHA CA");
    let dir = TempDir::new("server");
    let (ccert, ckey) = write_identity(&ca, &dir, "client", "DNS:client.example", "clientAuth");
    let ca_pem = dir.path("ca.pem");
    std::fs::write(&ca_pem, ca.cert.to_pem().unwrap()).unwrap();
    let cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let sc = ServerConfig::new(Arc::new(SingleCert(cert)));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let verifier = Arc::new(WebPkiVerifier::new(ca.store()).optional());
    let server = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        let mut s = ServerConnection::new(Arc::new(sc));
        let mut got = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(10);
        // Handshake and first line.
        while !got.contains(&b'\n') && Instant::now() < deadline {
            let _ = pull(&mut s, &mut sock).unwrap();
            let mut b = [0u8; 256];
            let n = s.recv(&mut b);
            got.extend_from_slice(&b[..n]);
        }
        assert!(s.post_handshake_auth_offered());
        s.request_client_auth(verifier, &[]).unwrap();
        flush(&mut s, &mut sock);
        let deadline = Instant::now() + Duration::from_secs(10);
        while s.post_handshake_auth_pending() && Instant::now() < deadline {
            let _ = pull(&mut s, &mut sock).unwrap();
        }
        let n = s.peer_certificates().len();
        let pending = s.post_handshake_auth_pending();
        s.send(b"done\n").unwrap();
        let _ = s.close();
        flush(&mut s, &mut sock);
        (n, pending, got)
    });
    let mut cmd = Command::new("openssl");
    cmd.args(["s_client", "-quiet", "-tls1_3", "-enable_pha"])
        .args(["-servername", HOST, "-verify_hostname", HOST])
        .arg("-connect")
        .arg(format!("127.0.0.1:{port}"))
        .arg("-CAfile")
        .arg(&ca_pem);
    if with_cert {
        cmd.arg("-cert").arg(&ccert).arg("-key").arg(&ckey);
    }
    let mut child = Proc(
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    child
        .0
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"ping\n")
        .unwrap();
    let (n, pending, got) = server.join().unwrap();
    assert_eq!(got, b"ping\n");
    assert!(!pending, "answer processed");
    n
}

#[test]
fn openssl_client_answers_opentls_server() {
    if !have_openssl() {
        eprintln!("openssl 4.x missing: test skipped");
        return;
    }
    // s_client sends its certificate and the CA (chain built from -CAfile).
    assert!(s_client_answers(true) >= 1);
    assert_eq!(s_client_answers(false), 0);
}

/// Runs `s_client` (extra arguments `args`, `line` on its standard input)
/// against one connection of `serve`; returns `s_client`'s standard output
/// and `serve`'s result.
fn with_s_client<T: Send + 'static>(
    args: &[&std::ffi::OsStr],
    line: &[u8],
    serve: impl FnOnce(TcpStream) -> T + Send + 'static,
) -> (String, T) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (sock, _) = listener.accept().unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        serve(sock)
    });
    let mut child = Proc(
        Command::new("openssl")
            .args(["s_client", "-tls1_3", "-enable_pha", "-msg", "-ign_eof"])
            .args(["-servername", HOST, "-verify_hostname", HOST])
            .arg("-connect")
            .arg(format!("127.0.0.1:{port}"))
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    child.0.stdin.as_mut().unwrap().write_all(line).unwrap();
    let r = server.join().unwrap();
    // The server closed: s_client ends.
    drop(child.0.stdin.take());
    let mut out = String::new();
    child
        .0
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    (out, r)
}

/// Reads until a line arrives (handshake included).
fn first_line(s: &mut ServerConnection, sock: &mut TcpStream) -> Vec<u8> {
    let mut got = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !got.contains(&b'\n') && Instant::now() < deadline {
        let _ = pull(s, sock).unwrap();
        let mut b = [0u8; 256];
        let n = s.recv(&mut b);
        got.extend_from_slice(&b[..n]);
    }
    got
}

#[test]
fn openssl_client_gets_tickets_after_the_answer() {
    if !have_openssl() {
        eprintln!("openssl 4.x missing: test skipped");
        return;
    }
    let ca = Ca::new("PHA CA");
    let dir = TempDir::new("tickets");
    let (ccert, ckey) = write_identity(&ca, &dir, "client", "DNS:client.example", "clientAuth");
    let ca_pem = dir.path("ca.pem");
    std::fs::write(&ca_pem, ca.cert.to_pem().unwrap()).unwrap();
    let sess = dir.path("sess.pem");
    let cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let verifier = Arc::new(WebPkiVerifier::new(ca.store()).optional());
    let sc = Arc::new(
        ServerConfig::new(Arc::new(SingleCert(cert)))
            .with_client_auth(verifier.clone())
            .with_post_handshake_client_auth_only()
            .with_session_tickets(Arc::new(AeadTicketer::new(3600).unwrap()), 2)
            .unwrap(),
    );

    // First connection: handshake (2 tickets), request, answer (2 more).
    let sc1 = sc.clone();
    let (out, (n, pending)) = with_s_client(
        &[
            "-CAfile".as_ref(),
            ca_pem.as_os_str(),
            "-cert".as_ref(),
            ccert.as_os_str(),
            "-key".as_ref(),
            ckey.as_os_str(),
            "-sess_out".as_ref(),
            sess.as_os_str(),
        ],
        b"ping\n",
        move |mut sock| {
            let mut s = ServerConnection::new(sc1);
            assert_eq!(first_line(&mut s, &mut sock), b"ping\n");
            s.request_client_auth(verifier, &[]).unwrap();
            flush(&mut s, &mut sock);
            let deadline = Instant::now() + Duration::from_secs(10);
            while s.post_handshake_auth_pending() && Instant::now() < deadline {
                let _ = pull(&mut s, &mut sock).unwrap();
            }
            s.send(b"done\n").unwrap();
            flush(&mut s, &mut sock);
            // Let s_client read the tickets and the line before closing.
            std::thread::sleep(Duration::from_millis(300));
            let _ = s.close();
            flush(&mut s, &mut sock);
            (s.peer_certificates().len(), s.post_handshake_auth_pending())
        },
    );
    assert!(!pending && n >= 1, "answer with a certificate");
    let tickets = out.matches("NewSessionTicket").count();
    assert_eq!(tickets, 4, "s_client output: {out}");
    // The answer comes before the last two tickets, the line after them.
    let answer = out.rfind("Finished").unwrap();
    let last_tickets = out.rmatch_indices("NewSessionTicket").nth(1).unwrap().0;
    assert!(answer < last_tickets, "s_client output: {out}");

    // Second connection: the last ticket (written by -sess_out) resumes
    // the session with the client certificate, without a request.
    let (_, (resumed, n)) = with_s_client(
        &[
            "-CAfile".as_ref(),
            ca_pem.as_os_str(),
            "-sess_in".as_ref(),
            sess.as_os_str(),
        ],
        b"again\n",
        move |mut sock| {
            let mut s = ServerConnection::new(sc);
            assert_eq!(first_line(&mut s, &mut sock), b"again\n");
            let r = (s.is_resumed(), s.peer_certificates().len());
            let _ = s.close();
            flush(&mut s, &mut sock);
            r
        },
    );
    assert!(resumed, "session resumed");
    assert!(n >= 1, "client certificate carried by the ticket");
}
