//! The façade against OpenSSL 4.x tools over local sockets: OpenTLS client
//! ↔ `openssl s_server` (TLS 1.3 with hybrid post-quantum group, hardened
//! TLS 1.2 on opt-in, wrong name refused) and `openssl s_client` ↔ OpenTLS
//! server (chain and name verified by OpenSSL, mTLS), security profiles both
//! ways (post-quantum groups negotiated with OpenSSL, `ErrorKind::Policy`
//! against classical-only or AES-128-only OpenSSL peers). Ephemeral keys and
//! certificates in a temporary directory removed at the end. Skipped when
//! `openssl` 4 is missing.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    missing_docs
)]

mod common;

use common::{Ca, HOST};
use opentls::{
    CertificateError, CipherSuite, ClientAuth, ClientConfig, ErrorKind, KeyExchangeGroup,
    ProtocolVersion, ProtocolVersions, SecurityProfile, ServerConfig, TlsStream,
};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn have_openssl() -> bool {
    Command::new("openssl")
        .arg("version")
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).starts_with("OpenSSL 4"))
}

/// Temporary directory removed at the end of the test.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "opentls-facade-interop-{tag}-{}-{:?}",
            std::process::id(),
            Instant::now()
        ));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn write(&self, name: &str, data: &str) -> PathBuf {
        let p = self.0.join(name);
        std::fs::write(&p, data).unwrap();
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Process killed at the end of the test.
struct Proc(Child);

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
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

/// `s_server -www` for one connection with the version option `version`.
fn s_server(cert: &Path, key: &Path, version: &str) -> (Proc, u16) {
    s_server_with(cert, key, &[version])
}

/// `s_server -www` for one connection with the options `args`.
fn s_server_with(cert: &Path, key: &Path, args: &[&str]) -> (Proc, u16) {
    let port = free_port();
    let child = Command::new("openssl")
        .args(["s_server", "-quiet", "-www", "-naccept", "1"])
        .args(args)
        .arg("-accept")
        .arg(format!("127.0.0.1:{port}"))
        .arg("-cert")
        .arg(cert)
        .arg("-key")
        .arg(key)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    (Proc(child), port)
}

/// GET / on `s_server -www`; returns the status page.
fn get(
    config: &ClientConfig,
    port: u16,
    name: &str,
) -> opentls::Result<(String, TlsStream<TcpStream>)> {
    let tcp = connect_retry(port);
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut tls = TlsStream::connect(config, name, tcp)?;
    tls.write_all(b"GET / HTTP/1.0\r\n\r\n")?;
    let mut page = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match tls.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => page.extend_from_slice(&buf[..n]),
            // s_server -www may close without close_notify.
            Err(_) => break,
        }
    }
    Ok((String::from_utf8_lossy(&page).into_owned(), tls))
}

#[test]
fn opentls_client_against_openssl_server() {
    if !have_openssl() {
        eprintln!("openssl 4 missing: test skipped");
        return;
    }
    let ca = Ca::new("Interop CA");
    let dir = TempDir::new("client");
    let p = ca.issue(&format!("DNS:{HOST}"), "serverAuth");
    let cert = dir.write("server.pem", &p.chain);
    let key = dir.write("server.key", &p.key);

    // TLS 1.3, default groups: hybrid X25519MLKEM768.
    let client = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .build()
        .unwrap();
    let (_srv, port) = s_server(&cert, &key, "-tls1_3");
    let (page, tls) = get(&client, port, HOST).unwrap();
    assert!(page.contains("TLSv1.3"), "{page}");
    assert_eq!(
        tls.connection().key_exchange_group(),
        Some(KeyExchangeGroup::X25519MlKem768)
    );

    // Hardened TLS 1.2 against a TLS 1.2-only server: refused by default…
    let (_srv, port) = s_server(&cert, &key, "-tls1_2");
    assert!(get(&client, port, HOST).is_err());
    // … negotiated once opted in.
    let opt_in = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .protocol_versions(ProtocolVersions::Tls13AndHardenedTls12)
        .build()
        .unwrap();
    let (_srv, port) = s_server(&cert, &key, "-tls1_2");
    let (page, tls) = get(&opt_in, port, HOST).unwrap();
    assert!(page.contains("TLSv1.2"), "{page}");
    assert_eq!(
        tls.connection().protocol_version(),
        Some(ProtocolVersion::Tls12)
    );

    // Wrong name: refused by the façade.
    let (_srv, port) = s_server(&cert, &key, "-tls1_3");
    let e = get(&client, port, "wrong.example").err().unwrap();
    assert_eq!(e.certificate_error(), Some(CertificateError::NameMismatch));
}

#[test]
fn security_profiles_against_openssl_server() {
    if !have_openssl() {
        eprintln!("openssl 4 missing: test skipped");
        return;
    }
    let ca = Ca::new("Interop CA");
    let dir = TempDir::new("profiles");
    let p = ca.issue(&format!("DNS:{HOST}"), "serverAuth");
    let cert = dir.write("server.pem", &p.chain);
    let key = dir.write("server.key", &p.key);
    let config = |profile| {
        ClientConfig::builder()
            .trust_anchors(ca.anchors())
            .security_profile(profile)
            .build()
            .unwrap()
    };

    // PostQuantumHybrid against OpenSSL's defaults: X25519MLKEM768.
    let (_srv, port) = s_server_with(&cert, &key, &["-tls1_3"]);
    let (page, tls) = get(&config(SecurityProfile::PostQuantumHybrid), port, HOST).unwrap();
    assert!(page.contains("TLSv1.3"), "{page}");
    let info = tls.info();
    assert!(info.is_post_quantum());
    assert_eq!(
        info.key_exchange_group(),
        Some(KeyExchangeGroup::X25519MlKem768)
    );

    // OpenSSL limited to classical groups: a policy failure, never a
    // downgrade.
    let (_srv, port) = s_server_with(&cert, &key, &["-tls1_3", "-groups", "X25519:P-256"]);
    let e = get(&config(SecurityProfile::PostQuantumHybrid), port, HOST)
        .err()
        .unwrap();
    assert_eq!(e.kind(), ErrorKind::Policy, "{e}");

    // SovereignPqc against OpenSSL offering SecP384r1MLKEM1024.
    let (_srv, port) = s_server_with(
        &cert,
        &key,
        &["-tls1_3", "-groups", "SecP384r1MLKEM1024:X25519MLKEM768"],
    );
    let (_, tls) = get(&config(SecurityProfile::SovereignPqc), port, HOST).unwrap();
    let info = tls.info();
    assert_eq!(
        info.key_exchange_group(),
        Some(KeyExchangeGroup::SecP384r1MlKem1024)
    );
    assert_eq!(info.cipher_suite(), Some(CipherSuite::Tls13Aes256GcmSha384));

    // SovereignPqc against OpenSSL limited to AES-128: refused.
    let (_srv, port) = s_server_with(
        &cert,
        &key,
        &[
            "-tls1_3",
            "-groups",
            "SecP384r1MLKEM1024",
            "-ciphersuites",
            "TLS_AES_128_GCM_SHA256",
        ],
    );
    let e = get(&config(SecurityProfile::SovereignPqc), port, HOST)
        .err()
        .unwrap();
    assert_eq!(e.kind(), ErrorKind::Policy, "{e}");
}

/// Façade server for one connection: reads a line, answers `pong`; returns
/// the number of peer certificates or the error text.
fn serve_once(config: ServerConfig) -> (u16, std::thread::JoinHandle<Result<usize, String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let h = std::thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut tls = TlsStream::accept(&config, tcp).map_err(|e| e.to_string())?;
        let mut line = Vec::new();
        let mut buf = [0u8; 256];
        while !line.contains(&b'\n') {
            let n = tls.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            line.extend_from_slice(&buf[..n]);
        }
        tls.write_all(b"pong\n").map_err(|e| e.to_string())?;
        tls.shutdown().map_err(|e| e.to_string())?;
        Ok(tls.connection().peer_certificates().len())
    });
    (port, h)
}

/// `s_client` to `port`: sends `ping`, returns stdout and success.
fn s_client(port: u16, ca: &Path, args: &[&str]) -> (String, bool) {
    let mut child = Proc(
        Command::new("openssl")
            .args(["s_client", "-quiet", "-verify_return_error"])
            .args(["-servername", HOST, "-verify_hostname", HOST])
            .args(args)
            .arg("-connect")
            .arg(format!("127.0.0.1:{port}"))
            .arg("-CAfile")
            .arg(ca)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let _ = child.0.stdin.as_mut().unwrap().write_all(b"ping\n");
    let mut out = String::new();
    let _ = child.0.stdout.take().unwrap().read_to_string(&mut out);
    let ok = child.0.wait().is_ok_and(|s| s.success());
    (out, ok)
}

#[test]
fn openssl_client_against_opentls_server() {
    if !have_openssl() {
        eprintln!("openssl 4 missing: test skipped");
        return;
    }
    let ca = Ca::new("Interop CA");
    let dir = TempDir::new("server");
    let ca_pem = dir.write("ca.pem", &ca.pem());

    let (port, h) = serve_once(ServerConfig::builder(ca.server()).build().unwrap());
    let (out, ok) = s_client(port, &ca_pem, &["-tls1_3"]);
    assert!(ok && out.contains("pong"), "{out}");
    assert_eq!(h.join().unwrap(), Ok(0));

    // mTLS: certificate presented by s_client and verified by the façade.
    let client_ca = Ca::new("Interop client CA");
    let c = client_ca.issue("DNS:client.example", "clientAuth");
    let cert = dir.write("client.pem", &c.chain);
    let key = dir.write("client.key", &c.key);
    let server = ServerConfig::builder(ca.server())
        .client_auth(ClientAuth::Required(client_ca.anchors()))
        .build()
        .unwrap();
    let (port, h) = serve_once(server.clone());
    let cert_arg = cert.to_str().unwrap();
    let key_arg = key.to_str().unwrap();
    let (out, ok) = s_client(port, &ca_pem, &["-cert", cert_arg, "-key", key_arg]);
    assert!(ok && out.contains("pong"), "{out}");
    assert_eq!(h.join().unwrap(), Ok(1));

    // mTLS required, s_client without a certificate: refused.
    let (port, h) = serve_once(server);
    let (out, _) = s_client(port, &ca_pem, &[]);
    assert!(!out.contains("pong"));
    let e = h.join().unwrap().unwrap_err();
    assert!(e.contains("certificate"), "{e}");
}

#[test]
fn openssl_client_against_post_quantum_server() {
    if !have_openssl() {
        eprintln!("openssl 4 missing: test skipped");
        return;
    }
    let ca = Ca::new("Interop CA");
    let dir = TempDir::new("pq-server");
    let ca_pem = dir.write("ca.pem", &ca.pem());
    let server = ServerConfig::builder(ca.server())
        .security_profile(SecurityProfile::PostQuantumHybrid)
        .build()
        .unwrap();

    // OpenSSL's default groups start with X25519MLKEM768.
    let (port, h) = serve_once(server.clone());
    let (out, ok) = s_client(port, &ca_pem, &["-tls1_3"]);
    assert!(ok && out.contains("pong"), "{out}");
    assert_eq!(h.join().unwrap(), Ok(0));

    // A classical-only s_client is refused.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let h = std::thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        TlsStream::accept(&server, tcp).map(|_| ()).unwrap_err()
    });
    let (out, ok) = s_client(port, &ca_pem, &["-tls1_3", "-groups", "X25519:P-256"]);
    assert!(!ok && !out.contains("pong"), "{out}");
    assert_eq!(h.join().unwrap().kind(), ErrorKind::Policy);
}
