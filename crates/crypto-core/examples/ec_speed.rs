//! Elliptic-curve operation throughput (portable).

use std::time::Instant;

use crypto_core::ec::{EcCurve, EcPrivateKey, EcdsaNonce};

fn main() -> Result<(), crypto_core::Error> {
    for curve in [EcCurve::P256, EcCurve::P384] {
        let key = EcPrivateKey::generate(curve)?;
        let peer = EcPrivateKey::generate(curve)?;
        let dg = [9u8; 32];
        let n = 100;
        let t = Instant::now();
        let mut sig = (Vec::new(), Vec::new());
        for _ in 0..n {
            sig = key.sign(&dg, EcdsaNonce::Random)?;
        }
        let sign = n as f64 / t.elapsed().as_secs_f64();
        let t = Instant::now();
        for _ in 0..n {
            key.public_key().verify(&dg, &sig.0, &sig.1)?;
        }
        let verify = n as f64 / t.elapsed().as_secs_f64();
        let t = Instant::now();
        for _ in 0..n {
            let _ = key.ecdh(peer.public_key())?;
        }
        let ecdh = n as f64 / t.elapsed().as_secs_f64();
        println!(
            "{:<16} sign {sign:>6.0}/s  verify {verify:>6.0}/s  ECDH {ecdh:>6.0}/s",
            curve.name()
        );
    }
    Ok(())
}
