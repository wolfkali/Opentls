//! `rand::bytes` throughput (portable AES-256 CTR_DRBG) by request size.

use std::time::Instant;

use crypto_core::rand;

fn main() -> Result<(), crypto_core::Error> {
    for len in [16usize, 64, 1024, 16 * 1024, 1 << 20] {
        let mut buf = vec![0u8; len];
        let total = 256usize << 20;
        let iters = (total / len).max(1);
        let t = Instant::now();
        for _ in 0..iters {
            rand::bytes(&mut buf)?;
        }
        let s = t.elapsed().as_secs_f64();
        println!(
            "requests of {len:>8} B: {:>8.1} MB/s, {:>7.0} ns/request",
            (iters * len) as f64 / s / 1e6,
            s * 1e9 / iters as f64
        );
    }
    Ok(())
}
