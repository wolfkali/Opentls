//! Linux kernel TLS over loopback TCP (decisions.md §1.38): OpenTLS client
//! and server streams, each side offloading to the kernel or staying in user
//! space, for the three AEADs in TLS 1.3 and 1.2: large transfers both ways,
//! `KeyUpdate` both ways (kernel rekeyed), `NewSessionTicket` after the
//! offload, `close_notify`; then `openssl s_server` / `s_client` facing an
//! offloaded OpenTLS side. Every test **skips** (prints why and passes) when
//! the kernel refuses the `tls` layer: module not loaded (`ENOENT`, loading
//! it needs `CAP_NET_ADMIN`: `sudo modprobe tls`), other systems.
//!
//! The state machine itself is also checked without the kernel
//! (`src/ktls_tests.rs`, user-space stand-in for the kernel).

#![cfg(target_os = "linux")]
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
use std::os::fd::AsFd;
use std::sync::{Arc, OnceLock};
use tls_proto::client::ClientConnection;
use tls_proto::config::{ClientConfig, ServerConfig};
use tls_proto::ktls::KtlsStatus;
use tls_proto::server::ServerConnection;
use tls_proto::sign::SingleCert;
use tls_proto::stream::Stream;
use tls_proto::suites::{CipherSuite, ProtocolVersion};
use tls_proto::ticket::AeadTicketer;
use tls_proto::verify::WebPkiVerifier;

const HOST: &str = "serveur.example";

const ALL: [CipherSuite; 6] = [
    CipherSuite::Tls13Aes128GcmSha256,
    CipherSuite::Tls13Aes256GcmSha384,
    CipherSuite::Tls13ChaCha20Poly1305Sha256,
    CipherSuite::EcdheEcdsaAes128GcmSha256,
    CipherSuite::EcdheEcdsaAes256GcmSha384,
    CipherSuite::EcdheEcdsaChaCha20Poly1305Sha256,
];

fn ca() -> &'static Ca {
    static CA: OnceLock<Ca> = OnceLock::new();
    CA.get_or_init(|| Ca::new("kTLS CA"))
}

/// Can this machine attach the `tls` layer? (Probe on a fresh loopback
/// connection.)
fn kernel_tls_available() -> bool {
    static OK: OnceLock<bool> = OnceLock::new();
    *OK.get_or_init(|| {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let _s = l.accept().unwrap();
        match crypto_core::ktls::enable_ulp(c.as_fd()) {
            Ok(()) => true,
            Err(e) => {
                eprintln!(
                    "SKIPPED: kernel TLS unavailable ({e}); `sudo modprobe tls` to run these tests"
                );
                false
            }
        }
    })
}

fn configs(suite: CipherSuite) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let cert = ca().certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let versions: &[ProtocolVersion] = if CipherSuite::TLS13.contains(&suite) {
        &[ProtocolVersion::Tls13]
    } else {
        &[ProtocolVersion::Tls12]
    };
    let cc = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca().store())))
        .with_protocol_versions(versions)
        .unwrap()
        .with_cipher_suites(&[suite])
        .unwrap();
    let sc = ServerConfig::new(Arc::new(SingleCert(cert)))
        .with_protocol_versions(versions)
        .unwrap()
        .with_cipher_suites(&[suite])
        .unwrap()
        .with_session_tickets(Arc::new(AeadTicketer::new(3600).unwrap()), 2)
        .unwrap();
    (Arc::new(cc), Arc::new(sc))
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(29).wrapping_add(seed))
        .collect()
}

const LEN: usize = 1 << 20;

/// One exchange: the client sends `LEN` bytes, the server echoes them back
/// in chunks of various sizes, a key update in each direction (TLS 1.3),
/// a second round, then `close_notify` both ways.
fn exchange(suite: CipherSuite, offload_client: bool, offload_server: bool) {
    let tls13 = CipherSuite::TLS13.contains(&suite);
    let (cc, sc) = configs(suite);
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (tcp, _) = l.accept().unwrap();
        let fd = tcp.try_clone().unwrap();
        let mut s = Stream::new(ServerConnection::new(sc), tcp);
        s.handshake().unwrap();
        let st = if offload_server {
            s.enable_ktls(fd.as_fd()).unwrap()
        } else {
            KtlsStatus::default()
        };
        for round in 0..2 {
            let mut got = vec![0u8; LEN];
            s.read_exact(&mut got).unwrap();
            assert_eq!(got, pattern(LEN, round), "server round {round}");
            for (i, chunk) in got.chunks(1000 + 7919 * usize::from(round)).enumerate() {
                if i == 3 && tls13 && round == 0 {
                    s.connection_mut().key_update(true).unwrap();
                }
                s.write_all(chunk).unwrap();
            }
            s.flush().unwrap();
        }
        let mut end = [0u8; 1];
        assert_eq!(s.read(&mut end).unwrap(), 0);
        s.shutdown().unwrap();
        st
    });
    let tcp = TcpStream::connect(addr).unwrap();
    let fd = tcp.try_clone().unwrap();
    let mut c = Stream::new(ClientConnection::new(cc, HOST).unwrap(), tcp);
    c.handshake().unwrap();
    let st = if offload_client {
        c.enable_ktls(fd.as_fd()).unwrap()
    } else {
        KtlsStatus::default()
    };
    for round in 0..2u8 {
        let data = pattern(LEN, round);
        c.write_all(&data).unwrap();
        if round == 1 && tls13 {
            c.connection_mut().key_update(false).unwrap();
        }
        c.flush().unwrap();
        let mut back = vec![0u8; LEN];
        // Small reads: records land in the stream's own buffer.
        let mut at = 0;
        while at < LEN {
            let n = c.read(&mut back[at..(at + 3000).min(LEN)]).unwrap();
            assert!(n > 0);
            at += n;
        }
        assert_eq!(back, data, "client round {round}");
    }
    if tls13 {
        // Tickets arrived after the offload, through the kernel.
        assert!(!c.connection_mut().take_sessions().is_empty());
    }
    c.shutdown().unwrap();
    let mut end = [0u8; 1];
    assert_eq!(c.read(&mut end).unwrap(), 0);
    let sst = server.join().unwrap();
    if offload_client {
        assert_eq!(st, KtlsStatus { tx: true, rx: true }, "client {suite:?}");
    }
    if offload_server {
        assert_eq!(sst, KtlsStatus { tx: true, rx: true }, "server {suite:?}");
    }
}

#[test]
fn opentls_both_offloaded() {
    if !kernel_tls_available() {
        return;
    }
    for suite in ALL {
        exchange(suite, true, true);
    }
}

#[test]
fn opentls_one_side_offloaded() {
    if !kernel_tls_available() {
        return;
    }
    for suite in ALL {
        exchange(suite, true, false);
        exchange(suite, false, true);
    }
}

fn have_openssl() -> bool {
    std::process::Command::new("openssl")
        .arg("version")
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).starts_with("OpenSSL 4"))
}

/// Certificate and key files of the server for `openssl`.
fn identity_files(tag: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("opentls-ktls-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (x, k) = ca().issue(
        Kind::P256,
        &format!("DNS:{HOST}"),
        "serverAuth",
        (-60, 86_400),
    );
    let (cert, key) = (dir.join("cert.pem"), dir.join("key.pem"));
    std::fs::write(&cert, x.to_pem().unwrap()).unwrap();
    std::fs::write(&key, k.to_pem().unwrap().expose_secret()).unwrap();
    (cert, key)
}

/// Offloaded OpenTLS client against `openssl s_server -www`.
#[test]
fn opentls_client_offloaded_against_openssl_server() {
    if !kernel_tls_available() || !have_openssl() {
        return;
    }
    let (cert, key) = identity_files("srv");
    for suite in ALL {
        let version = if CipherSuite::TLS13.contains(&suite) {
            "-tls1_3"
        } else {
            "-tls1_2"
        };
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut child = std::process::Command::new("openssl")
            .args(["s_server", "-quiet", version, "-www", "-naccept", "1"])
            .arg("-accept")
            .arg(format!("127.0.0.1:{port}"))
            .arg("-cert")
            .arg(&cert)
            .arg("-key")
            .arg(&key)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let tcp = (0..200)
            .find_map(|_| {
                TcpStream::connect(("127.0.0.1", port))
                    .map_err(|_| std::thread::sleep(std::time::Duration::from_millis(50)))
                    .ok()
            })
            .unwrap();
        let fd = tcp.try_clone().unwrap();
        let (cc, _) = configs(suite);
        let mut c = Stream::new(ClientConnection::new(cc, HOST).unwrap(), tcp);
        let st = c.enable_ktls(fd.as_fd()).unwrap();
        assert_eq!(st, KtlsStatus { tx: true, rx: true }, "{suite:?}");
        c.write_all(b"GET / HTTP/1.0\r\n\r\n").unwrap();
        let mut page = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match c.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => page.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => panic!("{suite:?}: {e}"),
            }
        }
        let page = String::from_utf8_lossy(&page);
        assert!(page.contains("200 ok"), "{suite:?}: {page}");
        let _ = child.kill();
        let _ = child.wait();
    }
}

/// `openssl s_client` against an offloaded OpenTLS server: the client's
/// line is answered through the kernel.
#[test]
fn openssl_client_against_offloaded_opentls_server() {
    if !kernel_tls_available() || !have_openssl() {
        return;
    }
    let ca_file = std::env::temp_dir().join(format!("opentls-ktls-ca-{}.pem", std::process::id()));
    std::fs::write(&ca_file, ca().cert.to_pem().unwrap()).unwrap();
    for suite in ALL {
        let version = if CipherSuite::TLS13.contains(&suite) {
            "-tls1_3"
        } else {
            "-tls1_2"
        };
        let (_, sc) = configs(suite);
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (tcp, _) = l.accept().unwrap();
            let fd = tcp.try_clone().unwrap();
            let mut s = Stream::new(ServerConnection::new(sc), tcp);
            let st = s.enable_ktls(fd.as_fd()).unwrap();
            let mut line = [0u8; 5];
            s.read_exact(&mut line).unwrap();
            assert_eq!(&line, b"ping\n");
            s.write_all(&pattern(200_000, 9)).unwrap();
            s.write_all(b"\npong\n").unwrap();
            s.shutdown().unwrap();
            st
        });
        let mut child = std::process::Command::new("openssl")
            .args(["s_client", "-quiet", version, "-servername", HOST])
            .arg("-connect")
            .arg(format!("127.0.0.1:{port}"))
            .arg("-CAfile")
            .arg(&ca_file)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        child.stdin.as_mut().unwrap().write_all(b"ping\n").unwrap();
        let out = child.wait_with_output().unwrap();
        let st = server.join().unwrap();
        assert_eq!(st, KtlsStatus { tx: true, rx: true }, "{suite:?}");
        assert!(out.stdout.ends_with(b"\npong\n"), "{suite:?}");
        assert_eq!(out.stdout.len(), 200_000 + 6, "{suite:?}");
    }
}

/// Without the kernel module, `enable_ktls` reports nothing offloaded and
/// the stream keeps working in user space.
#[test]
fn falls_back_to_user_space() {
    let (cc, sc) = configs(CipherSuite::Tls13Aes128GcmSha256);
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (tcp, _) = l.accept().unwrap();
        let mut s = Stream::new(ServerConnection::new(sc), tcp);
        let mut b = [0u8; 5];
        s.read_exact(&mut b).unwrap();
        s.write_all(&b).unwrap();
        s.shutdown().unwrap();
    });
    let tcp = TcpStream::connect(addr).unwrap();
    let fd = tcp.try_clone().unwrap();
    let mut c = Stream::new(ClientConnection::new(cc, HOST).unwrap(), tcp);
    let st = c.enable_ktls(fd.as_fd()).unwrap();
    assert_eq!(c.ktls_status(), st);
    if !kernel_tls_available() {
        assert_eq!(st, KtlsStatus::default());
    }
    c.write_all(b"hello").unwrap();
    let mut b = [0u8; 5];
    c.read_exact(&mut b).unwrap();
    assert_eq!(&b, b"hello");
    server.join().unwrap();
}

/// Throughput of 64 MiB client → server, with and without kernel TLS
/// (`cargo test --release -p tls-proto --test ktls -- --ignored
/// --nocapture`).
#[test]
#[ignore = "measurement"]
fn throughput() {
    if !kernel_tls_available() {
        return;
    }
    for suite in ALL {
        for offload in [false, true] {
            let (cc, sc) = configs(suite);
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = l.local_addr().unwrap();
            let total = 64usize << 20;
            let server = std::thread::spawn(move || {
                let (tcp, _) = l.accept().unwrap();
                let fd = tcp.try_clone().unwrap();
                let mut s = Stream::new(ServerConnection::new(sc), tcp);
                s.handshake().unwrap();
                if offload {
                    let st = s.enable_ktls(fd.as_fd()).unwrap();
                    assert_eq!(st, KtlsStatus { tx: true, rx: true });
                }
                let mut buf = vec![0u8; 1 << 16];
                let mut got = 0;
                while got < total {
                    got += s.read(&mut buf).unwrap();
                }
            });
            let tcp = TcpStream::connect(addr).unwrap();
            let fd = tcp.try_clone().unwrap();
            let mut c = Stream::new(ClientConnection::new(cc, HOST).unwrap(), tcp);
            c.handshake().unwrap();
            if offload {
                let st = c.enable_ktls(fd.as_fd()).unwrap();
                assert_eq!(st, KtlsStatus { tx: true, rx: true });
            }
            let chunk = vec![0x5au8; 1 << 16];
            let t = std::time::Instant::now();
            for _ in 0..total / chunk.len() {
                c.write_all(&chunk).unwrap();
            }
            server.join().unwrap();
            let s = t.elapsed().as_secs_f64();
            eprintln!(
                "{suite:?} kTLS {offload}: {:.0} MB/s",
                total as f64 / s / 1e6
            );
        }
    }
}
