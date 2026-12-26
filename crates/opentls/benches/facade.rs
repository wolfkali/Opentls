//! Dependency-free benchmarks of the `opentls` data path (`std::time`
//! clock): bulk transfer through the I/O-free connections (large and small
//! reader buffers, small records) and through `TlsStream` over an in-memory
//! transport. Client and server run in the same process: each figure
//! counts both sides (encryption and decryption).
//!
//! Usage: `cargo bench -p opentls [filter]`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::missing_docs_in_private_items,
    missing_docs,
    unreachable_pub
)]

#[path = "../tests/common/mod.rs"]
mod common;

use common::{Ca, HOST, pump};
use opentls::TlsStream;
use opentls::{ClientConfig, ClientConnection, Connection, ServerConfig, ServerConnection};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::hint::black_box;
use std::io::{self, Read, Write};
use std::rc::Rc;
use std::time::{Duration, Instant};

/// Target duration per measurement.
const TARGET: Duration = Duration::from_secs(2);

/// Bytes moved per iteration.
const TOTAL: usize = 16 * 1024 * 1024;

/// Runs `f` until `TARGET` and prints the median time and throughput.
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
    }
    samples.sort();
    let med = samples[samples.len() / 2];
    println!(
        "{name:<44} {:>10.3} ms  (n = {:>5})  {:8.1} MB/s",
        med.as_secs_f64() * 1e3,
        samples.len(),
        bytes as f64 / med.as_secs_f64() / 1_000_000.0
    );
}

/// Connected pair (default suite).
fn pair(ca: &Ca) -> (ClientConnection, ServerConnection) {
    let cc = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .build()
        .unwrap();
    let sc = ServerConfig::builder(ca.server()).build().unwrap();
    let mut c = ClientConnection::new(&cc, HOST).unwrap();
    let mut s = ServerConnection::new(&sc);
    let (a, b) = pump(&mut c, &mut s);
    a.unwrap();
    b.unwrap();
    (c, s)
}

/// Client → server transfer of `TOTAL` bytes in `block`-byte sends, read
/// with a `rbuf`-byte buffer.
fn transfer(c: &mut ClientConnection, s: &mut ServerConnection, block: usize, rbuf: usize) {
    let data = vec![0x5au8; block];
    let mut buf = vec![0u8; rbuf];
    let mut wire = Vec::new();
    let mut got = 0;
    while got < TOTAL {
        c.send(&data).unwrap();
        wire.clear();
        wire.extend_from_slice(&c.take_tls());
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

/// One direction of an in-memory byte pipe.
type Pipe = Rc<RefCell<VecDeque<u8>>>;

/// In-memory transport: reads from `rx`, writes to `tx`.
struct Mem {
    rx: Pipe,
    tx: Pipe,
}

impl Read for Mem {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.rx.borrow_mut().read(buf)
    }
}

impl Write for Mem {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.tx.borrow_mut().write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn facade_benches(filter: &str) {
    let ca = Ca::new("Bench CA");
    let (mut c, mut s) = pair(&ca);
    let suite = c.cipher_suite();
    println!("suite: {suite:?}");
    bench(
        filter,
        "facade/io-free/16k-send/64k-recv",
        TOTAL as u64,
        || transfer(&mut c, &mut s, 16 * 1024, 64 * 1024),
    );
    bench(
        filter,
        "facade/io-free/64k-send/1500-recv",
        TOTAL as u64,
        || transfer(&mut c, &mut s, 64 * 1024, 1500),
    );
    bench(
        filter,
        "facade/io-free/1k-send/16k-recv",
        TOTAL as u64,
        || transfer(&mut c, &mut s, 1024, 16 * 1024),
    );
    // TlsStream over an in-memory transport (handshake done I/O-free).
    let (c, s) = pair(&ca);
    let (a, b): (Pipe, Pipe) = Default::default();
    let mut cs = TlsStream::handshake_with(
        Connection::Client(c),
        Mem {
            rx: b.clone(),
            tx: a.clone(),
        },
    )
    .unwrap();
    let mut ss = TlsStream::handshake_with(Connection::Server(s), Mem { rx: a, tx: b }).unwrap();
    let block = vec![0x5au8; 64 * 1024];
    let mut buf = vec![0u8; 16 * 1024];
    bench(
        filter,
        "facade/tls-stream/64k-write/16k-read",
        TOTAL as u64,
        || {
            let mut got = 0;
            while got < TOTAL {
                cs.write_all(&block).unwrap();
                let mut left = block.len();
                while left > 0 {
                    let n = ss.read(&mut buf).unwrap();
                    left -= n;
                    got += n;
                }
            }
            black_box(got);
        },
    );
}

fn main() {
    let filter = std::env::args()
        .skip(1)
        .find(|a| !a.starts_with("--"))
        .unwrap_or_default();
    println!("opentls: median per iteration (client and server in memory)");
    facade_benches(&filter);
}
