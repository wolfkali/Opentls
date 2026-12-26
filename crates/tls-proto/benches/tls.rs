//! Dependency-free `tls-proto` benchmarks (`std::time` clock):
//! TLS 1.3 handshakes (classical and hybrid groups, key
//! families), hardened TLS 1.2 and resumption; application throughput per
//! suite. Everything happens in memory, client and
//! server in the same process (each measurement counts both sides).
//!
//! Usage: `cargo bench -p tls-proto [filter]` (the filter keeps the
//! measurements whose name contains it).

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::missing_docs_in_private_items,
    missing_docs
)]

#[path = "../tests/common/mod.rs"]
mod common;

use common::{Ca, Kind, pump};
use std::hint::black_box;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tls_proto::client::ClientConnection;
use tls_proto::config::{ClientConfig, ServerConfig};
use tls_proto::kx::{NamedGroup, Parallelism};
use tls_proto::server::ServerConnection;
use tls_proto::sign::SingleCert;
use tls_proto::suites::{CipherSuite, ProtocolVersion};
use tls_proto::ticket::{AeadTicketer, StoredSession};
use tls_proto::verify::WebPkiVerifier;

const HOST: &str = "serveur.example";

/// Target duration per measurement.
const TARGET: Duration = Duration::from_secs(2);

/// Runs `f` until `TARGET` (after one warm-up iteration) and
/// prints the median time per iteration; `bytes`: useful bytes per
/// iteration (throughput shown if non-zero).
fn bench(filter: &str, name: &str, bytes: u64, mut f: impl FnMut()) {
    if !name.contains(filter) {
        return;
    }
    f();
    let mut samples = Vec::new();
    let start = Instant::now();
    while start.elapsed() < TARGET || samples.len() < 5 {
        let t = Instant::now();
        f();
        samples.push(t.elapsed());
        if samples.len() >= 10_000 {
            break;
        }
    }
    samples.sort();
    let med = samples[samples.len() / 2];
    let rate = if bytes > 0 {
        format!(
            "  {:8.1} MB/s",
            bytes as f64 / med.as_secs_f64() / 1_000_000.0
        )
    } else {
        format!("  {:8.0} /s", 1.0 / med.as_secs_f64())
    };
    println!(
        "{name:<44} {:>10.3} ms  (n = {:>5}){rate}",
        med.as_secs_f64() * 1e3,
        samples.len()
    );
}

/// Client and server configurations for a `kind` certificate.
fn configs(ca: &Ca, kind: Kind) -> (ClientConfig, ServerConfig) {
    let cert = ca.certified(kind, &format!("DNS:{HOST}"), "serverAuth");
    (
        ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store()))),
        ServerConfig::new(Arc::new(SingleCert(cert))),
    )
}

/// Full in-memory handshake.
fn handshake(
    cc: &Arc<ClientConfig>,
    sc: &Arc<ServerConfig>,
) -> (ClientConnection, ServerConnection) {
    let mut c = ClientConnection::new(cc.clone(), HOST).unwrap();
    let mut s = ServerConnection::new(sc.clone());
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    (c, s)
}

/// Transfer of `total` bytes client → server in 16 KiB blocks.
fn transfer(c: &mut ClientConnection, s: &mut ServerConnection, total: usize) {
    transfer_with(c, s, total, 16 * 1024, 64 * 1024);
}

/// Transfer of `total` bytes client → server in `block`-byte sends, read
/// with a `rbuf`-byte buffer.
fn transfer_with(
    c: &mut ClientConnection,
    s: &mut ServerConnection,
    total: usize,
    block: usize,
    rbuf: usize,
) {
    let block = vec![0x5au8; block];
    let mut buf = vec![0u8; rbuf];
    let mut got = 0;
    while got < total {
        c.send(&block).unwrap();
        let wire = c.take_tls();
        let mut off = 0;
        while off < wire.len() {
            let n = s.read_tls(&wire[off..]);
            off += n;
            s.process().unwrap();
            loop {
                let k = s.recv(&mut buf);
                if k == 0 {
                    break;
                }
                got += k;
            }
        }
    }
    black_box(got);
}

fn tls_benches(filter: &str) {
    let ca = Ca::new("Bench CA");
    for (kname, kind) in [
        ("p256", Kind::P256),
        ("ed25519", Kind::Ed25519),
        ("mldsa65", Kind::MlDsa65),
    ] {
        for (gname, group) in [
            ("x25519", NamedGroup::X25519),
            ("x25519mlkem768", NamedGroup::X25519MlKem768),
        ] {
            let (cc, sc) = configs(&ca, kind);
            let cc = Arc::new(cc.with_groups(&[group], &[group]).unwrap());
            let sc = Arc::new(sc.with_groups(&[group]).unwrap());
            bench(
                filter,
                &format!("tls13/handshake/{kname}/{gname}"),
                0,
                || {
                    black_box(handshake(&cc, &sc));
                },
            );
        }
    }
    // Parallel halves of the hybrid key exchange (`with_parallelism`):
    // sequential, automatic and forced, on both sides.
    for (gname, group) in [
        ("x25519mlkem768", NamedGroup::X25519MlKem768),
        ("secp384r1mlkem1024", NamedGroup::SecP384r1MlKem1024),
        ("mlkem1024x448", NamedGroup::MlKem1024X448),
        ("hqckem192x25519", NamedGroup::HqcKem192X25519),
        ("hqckem256x448", NamedGroup::HqcKem256X448),
        ("hqckem256mlkem1024x448", NamedGroup::HqcKem256MlKem1024X448),
    ] {
        for (mode, par) in [
            ("seq", Parallelism::Sequential),
            ("auto", Parallelism::Auto),
            ("par", Parallelism::Parallel),
        ] {
            let name = format!("tls13/parallel/{gname}/{mode}");
            if !name.contains(filter) {
                continue;
            }
            let (cc, sc) = configs(&ca, Kind::P256);
            let cc = Arc::new(
                cc.with_groups(&[group], &[group])
                    .unwrap()
                    .with_parallelism(par),
            );
            let sc = Arc::new(sc.with_groups(&[group]).unwrap().with_parallelism(par));
            bench(filter, &name, 0, || {
                black_box(handshake(&cc, &sc));
            });
        }
    }
    // Hardened TLS 1.2 (ECDHE-ECDSA, X25519).
    let (cc, sc) = configs(&ca, Kind::P256);
    let v12 = [ProtocolVersion::Tls12];
    let cc12 = Arc::new(cc.clone().with_protocol_versions(&v12).unwrap());
    let sc12 = Arc::new(sc.clone().with_protocol_versions(&v12).unwrap());
    bench(filter, "tls12/handshake/p256/x25519", 0, || {
        black_box(handshake(&cc12, &sc12));
    });
    // TLS 1.3 resumption with a ticket.
    let ticketer = Arc::new(AeadTicketer::new(3600).unwrap());
    let sct = Arc::new(sc.clone().with_session_tickets(ticketer, 1).unwrap());
    let cca = Arc::new(cc.clone());
    let (mut c, mut s) = handshake(&cca, &sct);
    c.send(b"x").unwrap();
    s.send(b"y").unwrap();
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    let _ = c.recv(&mut [0; 4]);
    // Session kept as DER (not clonable) and read back on each iteration.
    let der = c.take_sessions().pop().unwrap().to_der(0).unwrap();
    bench(filter, "tls13/resumption/p256/x25519mlkem768", 0, || {
        let mut c = ClientConnection::with_session(
            cca.clone(),
            HOST,
            Some(StoredSession::from_der(der.expose_secret()).unwrap().0),
        )
        .unwrap();
        let mut s = ServerConnection::new(sct.clone());
        let (rc, rs) = pump(&mut c, &mut s);
        rc.unwrap();
        rs.unwrap();
        assert!(c.is_resumed());
    });
    // Application throughput per suite (16 MiB per iteration).
    const TOTAL: usize = 16 * 1024 * 1024;
    for suite in CipherSuite::TLS13 {
        let cc = Arc::new(cc.clone().with_cipher_suites(&[suite]).unwrap());
        let scs = Arc::new(sc.clone());
        let (mut c, mut s) = handshake(&cc, &scs);
        bench(
            filter,
            &format!("tls13/throughput/{suite:?}"),
            TOTAL as u64,
            || transfer(&mut c, &mut s, TOTAL),
        );
    }
    let cc = Arc::new(cc.clone());
    let scs = Arc::new(sc.clone());
    let (mut c, mut s) = handshake(&cc, &scs);
    bench(filter, "tls13/throughput/1k-records", TOTAL as u64, || {
        transfer_with(&mut c, &mut s, TOTAL, 1024, 16 * 1024);
    });
    bench(
        filter,
        "tls13/throughput/1500-byte-reads",
        TOTAL as u64,
        || {
            transfer_with(&mut c, &mut s, TOTAL, 64 * 1024, 1500);
        },
    );
    // Memory per connection: struct sizes and buffer capacity of an
    // established pair after a 64 KiB transfer.
    if "tls13/memory".contains(filter) {
        let (mut c, mut s) = handshake(&cc, &scs);
        transfer_with(&mut c, &mut s, 64 * 1024, 16 * 1024, 64 * 1024);
        println!(
            "tls13/memory: size_of ClientConnection {} B, ServerConnection {} B; \
             buffer capacity client {} B, server {} B",
            core::mem::size_of::<ClientConnection>(),
            core::mem::size_of::<ServerConnection>(),
            c.buffer_capacity(),
            s.buffer_capacity(),
        );
    }
}

fn main() {
    // `cargo bench` passes `--bench`; the first other argument is the filter.
    let filter = std::env::args()
        .skip(1)
        .find(|a| !a.starts_with("--"))
        .unwrap_or_default();
    println!("tls-proto: median per iteration (client and server in memory)");
    tls_benches(&filter);
}
