//! RSA operation throughput (portable, no hardware acceleration).

use std::time::Instant;

use crypto_core::digest::DigestAlgorithm;
use crypto_core::rsa::RsaPrivateKey;

fn main() -> Result<(), crypto_core::Error> {
    for bits in [2048usize, 3072, 4096] {
        let t = Instant::now();
        let key = RsaPrivateKey::generate(bits, &[1, 0, 1])?;
        let keygen = t.elapsed();
        let k = key.public_key().size();
        let dg = [7u8; 32];
        let mut sig = vec![0u8; k];
        let n = 50;
        let t = Instant::now();
        for _ in 0..n {
            key.sign_pkcs1v15(Some(DigestAlgorithm::Sha256), &dg, &mut sig)?;
        }
        let sign = t.elapsed().as_secs_f64() / f64::from(n);
        let t = Instant::now();
        for _ in 0..n * 20 {
            key.public_key()
                .verify_pkcs1v15(Some(DigestAlgorithm::Sha256), &dg, &sig)?;
        }
        let verify = t.elapsed().as_secs_f64() / f64::from(n * 20);
        println!(
            "RSA-{bits}: keygen {keygen:?}, sign {:.0}/s, verify {:.0}/s",
            1.0 / sign,
            1.0 / verify
        );
    }
    Ok(())
}
