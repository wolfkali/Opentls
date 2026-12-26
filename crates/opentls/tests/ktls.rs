//! Linux kernel TLS through the façade (`TlsStream::enable_ktls`, opt-in,
//! decisions.md §1.38): loopback TCP, both sides offloaded, 4 MiB each way,
//! key updates in both directions, session tickets after the offload,
//! `close_notify`. **Skips** (prints why, passes) when the kernel refuses the
//! `tls` layer (`sudo modprobe tls` to run it); the fallback to user space is
//! checked in every case.

#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    missing_docs
)]

mod common;

use common::{Ca, HOST};
use opentls::{ClientConfig, KernelTls, ServerConfig, TlsStream};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(13).wrapping_add(seed))
        .collect()
}

const LEN: usize = 4 << 20;

/// Does the kernel accept the `tls` layer? (Probe on its own loopback
/// connection, so that a façade that offloads nothing is not taken for a
/// missing module.)
fn kernel_accepts_tls() -> bool {
    use std::os::fd::AsFd;
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
    let _s = l.accept().unwrap();
    crypto_core::ktls::enable_ulp(c.as_fd()).is_ok()
}

#[test]
fn kernel_tls_round_trip_or_user_space_fallback() {
    let ca = Ca::new("kTLS CA");
    let client = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .build()
        .unwrap();
    let server = ServerConfig::builder(ca.server()).build().unwrap();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let srv = std::thread::spawn(move || {
        let (tcp, _) = l.accept().unwrap();
        let mut s = TlsStream::accept(&server, tcp).unwrap();
        let k = s.enable_ktls().unwrap();
        assert_eq!(s.kernel_tls(), k);
        let mut got = vec![0u8; LEN];
        s.read_exact(&mut got).unwrap();
        assert_eq!(got, pattern(LEN, 1));
        s.connection_mut().key_update(true).unwrap();
        s.write_all(&pattern(LEN, 2)).unwrap();
        s.flush().unwrap();
        let mut end = [0u8; 1];
        assert_eq!(s.read(&mut end).unwrap(), 0);
        s.shutdown().unwrap();
        k
    });
    let tcp = TcpStream::connect(addr).unwrap();
    let mut c = TlsStream::connect(&client, HOST, tcp).unwrap();
    let k = c.enable_ktls().unwrap();
    c.write_all(&pattern(LEN, 1)).unwrap();
    c.flush().unwrap();
    let mut back = vec![0u8; LEN];
    c.read_exact(&mut back).unwrap();
    assert_eq!(back, pattern(LEN, 2));
    c.connection_mut().key_update(false).unwrap();
    assert!(!c.take_sessions().is_empty());
    c.shutdown().unwrap();
    let mut end = [0u8; 1];
    assert_eq!(c.read(&mut end).unwrap(), 0);
    let ks = srv.join().unwrap();
    if !kernel_accepts_tls() {
        eprintln!("SKIPPED: kernel TLS unavailable (`sudo modprobe tls`); user space checked");
        assert_eq!(ks, KernelTls::default());
    } else {
        let both = KernelTls {
            send: true,
            receive: true,
        };
        assert_eq!((k, ks), (both, both));
    }
}
