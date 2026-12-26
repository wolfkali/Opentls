//! Batch API benchmarks (decisions.md §1.38): one-by-one calls versus one
//! batch call over the same messages (`cargo bench -p crypto-core --bench
//! batch -- [FILTER] [SCALE]`), std-only timing, no dependency.
//!
//! Each line prints the throughput of the single loop, of the batch call,
//! and their ratio (batch / single, > 1 = batch faster). Messages of one
//! case all have the same length; keys are distinct per message (the
//! many-sessions case).

#![allow(
    clippy::unwrap_used,
    clippy::cast_precision_loss,
    clippy::indexing_slicing,
    missing_docs
)]

use std::hint::black_box;
use std::time::Instant;

use crypto_core::aead::{AesGcm, ChaCha20Poly1305};
use crypto_core::batch::{
    OpenItem, SealItem, aes_gcm_open_many, aes_gcm_seal_many, chacha20poly1305_open_many,
    chacha20poly1305_seal_many, hash_many,
};
use crypto_core::cipher::Aes;
use crypto_core::digest::{DigestAlgorithm, hash};

/// Seconds per call of `f`, best of 5 runs of `iters` calls.
fn time(iters: u64, mut f: impl FnMut()) -> f64 {
    f();
    let mut best = f64::MAX;
    for _ in 0..5 {
        let t = Instant::now();
        for _ in 0..iters {
            f();
        }
        best = best.min(t.elapsed().as_secs_f64() / iters as f64);
    }
    best
}

/// Iterations for about `budget` bytes per run.
fn iters_for(bytes: usize, scale: u64) -> u64 {
    ((8 << 20) / bytes.max(1) as u64).clamp(4, 20_000) * scale
}

/// Prints one comparison line.
fn report(name: &str, bytes: usize, single: f64, batch: f64) {
    let mb = |t: f64| bytes as f64 / t / 1e6;
    println!(
        "{name:<34} single {:>9.1} MB/s   batch {:>9.1} MB/s   ratio {:>5.2}",
        mb(single),
        mb(batch),
        single / batch
    );
}

fn main() {
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| !a.starts_with("--"))
        .collect();
    let filter = args.first().cloned().unwrap_or_default();
    let scale: u64 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(1);
    let sizes = [64usize, 256, 1024, 16384];
    let counts = [8usize, 64];

    for &len in &sizes {
        for &n in &counts {
            let total = len * n;
            let it = iters_for(total, scale);
            // ChaCha20-Poly1305.
            let name = format!("chacha20-poly1305 seal {len}B x{n}");
            if name.contains(filter.as_str()) {
                let keys: Vec<ChaCha20Poly1305> = (0..n)
                    .map(|i| ChaCha20Poly1305::new(&[i as u8; 32]))
                    .collect();
                let nonces: Vec<[u8; 12]> = (0..n).map(|i| [i as u8 ^ 0x5a; 12]).collect();
                let mut bufs = vec![vec![7u8; len]; n];
                let single = time(it, || {
                    for ((k, nn), b) in keys.iter().zip(&nonces).zip(bufs.iter_mut()) {
                        black_box(k.seal_in_place(nn, b"aad", b).unwrap());
                    }
                });
                let batch = time(it, || {
                    let mut items: Vec<SealItem<'_, ChaCha20Poly1305>> = keys
                        .iter()
                        .zip(&nonces)
                        .zip(bufs.iter_mut())
                        .map(|((k, nn), b)| SealItem {
                            key: k,
                            nonce: nn,
                            aad: b"aad",
                            buf: b,
                        })
                        .collect();
                    black_box(chacha20poly1305_seal_many(&mut items));
                });
                report(&name, total, single, batch);
            }
            let name = format!("chacha20-poly1305 open {len}B x{n}");
            if name.contains(filter.as_str()) {
                let keys: Vec<ChaCha20Poly1305> = (0..n)
                    .map(|i| ChaCha20Poly1305::new(&[i as u8; 32]))
                    .collect();
                let nonces: Vec<[u8; 12]> = (0..n).map(|i| [i as u8 ^ 0x5a; 12]).collect();
                let mut bufs = vec![vec![7u8; len]; n];
                // Wrong tags: the open fails after the tag check, the
                // buffers stay unchanged, so every run does the same work
                // (tag computation; the decryption of valid items is the
                // seal cost above).
                let tags = vec![[0u8; 16]; n];
                let single = time(it, || {
                    for (((k, nn), b), t) in
                        keys.iter().zip(&nonces).zip(bufs.iter_mut()).zip(&tags)
                    {
                        black_box(k.open_in_place(nn, b"aad", b, t).is_err());
                    }
                });
                let batch = time(it, || {
                    let mut items: Vec<OpenItem<'_, ChaCha20Poly1305>> = keys
                        .iter()
                        .zip(&nonces)
                        .zip(bufs.iter_mut())
                        .zip(&tags)
                        .map(|(((k, nn), b), t)| OpenItem {
                            key: k,
                            nonce: nn,
                            aad: b"aad",
                            buf: b,
                            tag: t,
                        })
                        .collect();
                    black_box(chacha20poly1305_open_many(&mut items));
                });
                report(&name, total, single, batch);
            }
            // AES-GCM.
            for klen in [16usize, 32] {
                let name = format!("aes-{}-gcm seal {len}B x{n}", klen * 8);
                if name.contains(filter.as_str()) {
                    let keys: Vec<AesGcm> = (0..n)
                        .map(|i| AesGcm::new(Aes::new(&vec![i as u8; klen]).unwrap()))
                        .collect();
                    let nonces: Vec<[u8; 12]> = (0..n).map(|i| [i as u8 ^ 0x5a; 12]).collect();
                    let mut bufs = vec![vec![7u8; len]; n];
                    let single = time(it, || {
                        for ((k, nn), b) in keys.iter().zip(&nonces).zip(bufs.iter_mut()) {
                            black_box(k.seal_in_place(nn, b"aad", b).unwrap());
                        }
                    });
                    let batch = time(it, || {
                        let mut items: Vec<SealItem<'_, AesGcm>> = keys
                            .iter()
                            .zip(&nonces)
                            .zip(bufs.iter_mut())
                            .map(|((k, nn), b)| SealItem {
                                key: k,
                                nonce: nn,
                                aad: b"aad",
                                buf: b,
                            })
                            .collect();
                        black_box(aes_gcm_seal_many(&mut items));
                    });
                    report(&name, total, single, batch);
                }
                let name = format!("aes-{}-gcm open {len}B x{n}", klen * 8);
                if name.contains(filter.as_str()) {
                    let keys: Vec<AesGcm> = (0..n)
                        .map(|i| AesGcm::new(Aes::new(&vec![i as u8; klen]).unwrap()))
                        .collect();
                    let nonces: Vec<[u8; 12]> = (0..n).map(|i| [i as u8 ^ 0x5a; 12]).collect();
                    let mut bufs = vec![vec![7u8; len]; n];
                    let tags = vec![[0u8; 16]; n];
                    let single = time(it, || {
                        for (((k, nn), b), t) in
                            keys.iter().zip(&nonces).zip(bufs.iter_mut()).zip(&tags)
                        {
                            black_box(k.open_in_place(nn, b"aad", b, t).is_err());
                        }
                    });
                    let batch = time(it, || {
                        let mut items: Vec<OpenItem<'_, AesGcm>> = keys
                            .iter()
                            .zip(&nonces)
                            .zip(bufs.iter_mut())
                            .zip(&tags)
                            .map(|(((k, nn), b), t)| OpenItem {
                                key: k,
                                nonce: nn,
                                aad: b"aad",
                                buf: b,
                                tag: t,
                            })
                            .collect();
                        black_box(aes_gcm_open_many(&mut items));
                    });
                    report(&name, total, single, batch);
                }
            }
            // Hashing.
            for alg in [
                DigestAlgorithm::Sha256,
                DigestAlgorithm::Sha384,
                DigestAlgorithm::Sha512,
                DigestAlgorithm::Sha3_256,
                DigestAlgorithm::Sha3_512,
                DigestAlgorithm::Shake128,
                DigestAlgorithm::Shake256,
            ] {
                let name = format!("{} {len}B x{n}", alg.name().to_lowercase());
                if !name.contains(filter.as_str()) {
                    continue;
                }
                let ol = if alg.is_xof() { 32 } else { alg.output_len() };
                let msgs: Vec<Vec<u8>> = (0..n).map(|i| vec![i as u8; len]).collect();
                let refs: Vec<&[u8]> = msgs.iter().map(Vec::as_slice).collect();
                let mut out = vec![0u8; n * ol];
                let single = time(it, || {
                    for (m, o) in refs.iter().zip(out.chunks_exact_mut(ol)) {
                        if alg.is_xof() {
                            let mut h = crypto_core::digest::Hasher::new(alg);
                            h.update(m);
                            h.finalize_xof_into(o).unwrap();
                        } else {
                            hash(alg, m, o).unwrap();
                        }
                    }
                    black_box(&out);
                });
                let batch = time(it, || {
                    hash_many(alg, &refs, ol, &mut out).unwrap();
                    black_box(&out);
                });
                report(&name, total, single, batch);
            }
        }
    }
}
