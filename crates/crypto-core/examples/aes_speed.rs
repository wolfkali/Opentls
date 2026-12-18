//! AES throughput (portable, constant time): AES-GCM (batched encryption),
//! PBES2 AES-CBC decryption (batched, parallel), key setup.
//! The raw primitive (ECB) and standalone CTR are not exposed
//! (`docs/specs/decisions.md` §1.9 and §1.12).

use std::hint::black_box;
use std::time::Instant;

use crypto_core::aead::Gcm;
use crypto_core::cipher::{Aes, pbes2_cbc};

fn main() -> Result<(), crypto_core::Error> {
    for klen in [16usize, 32] {
        let aes = Aes::new(&vec![7u8; klen])?;
        let mut blocks = vec![[0u8; 16]; 4096];
        let n = 200;
        let gcm = Gcm::new(Aes::new(&vec![7u8; klen])?);
        let t = Instant::now();
        for _ in 0..n {
            black_box(
                gcm.seal_in_place(&[1u8; 12], &[], blocks.as_flattened_mut())
                    .ok(),
            );
        }
        let s = t.elapsed().as_secs_f64();
        let mbs = (n * blocks.len() * 16) as f64 / s / 1e6;
        let t = Instant::now();
        for _ in 0..n {
            pbes2_cbc::decrypt(&aes, &mut [0u8; 16], &mut blocks);
        }
        let ds = (n * blocks.len() * 16) as f64 / t.elapsed().as_secs_f64() / 1e6;
        let t = Instant::now();
        let ks = 20_000;
        for i in 0..ks {
            black_box(Aes::new(&vec![i as u8; klen])?);
        }
        let kns = t.elapsed().as_nanos() as f64 / ks as f64;
        println!(
            "AES-{}: GCM {mbs:.0} MB/s, CBC decryption {ds:.0} MB/s, key {kns:.0} ns",
            klen * 8
        );
    }
    Ok(())
}
