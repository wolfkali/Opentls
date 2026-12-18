//! SHA-2 throughput, to compare with
//! `openssl speed -evp sha256 -bytes 16384` (same block size).
//!
//! ```text
//! cargo run --release --example sha2_speed
//! ```

#![allow(clippy::unwrap_used, missing_docs)]

use std::hint::black_box;
use std::time::{Duration, Instant};

use crypto_core::digest::{DigestAlgorithm, hash};

fn main() {
    const CHUNK: usize = 16 * 1024;
    let data = vec![0x5Au8; CHUNK];
    let mut out = [0u8; 64];
    println!("{:<14} {:>12}", "algorithme", "Mo/s (16 Kio)");
    for &alg in DigestAlgorithm::ALL.iter().filter(|a| !a.is_xof()) {
        let start = Instant::now();
        let mut bytes = 0usize;
        while start.elapsed() < Duration::from_millis(700) {
            for _ in 0..64 {
                hash(alg, black_box(&data), &mut out).unwrap();
                black_box(&out);
                bytes += CHUNK;
            }
        }
        let mbps = bytes as f64 / start.elapsed().as_secs_f64() / 1e6;
        println!("{:<14} {:>12.1}", alg.name(), mbps);
    }
}
