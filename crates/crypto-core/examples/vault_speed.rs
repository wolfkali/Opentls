//! Cost of vault operations in ordinary and encrypted modes
//! (`crypto_core::vault`): median of several batches, in microseconds.

use std::hint::black_box;
use std::time::{Duration, Instant};

use crypto_core::Error;
use crypto_core::digest::DigestAlgorithm;
use crypto_core::pqc::{MlDsaParams, SlhDsaParams};
use crypto_core::vault::{AeadAlgorithm, Export, SecretVault, SigningAlgorithm};

/// Median time of one call of `f`, in microseconds (15 batches of at least
/// 20 ms and one call).
fn time(mut f: impl FnMut() -> Result<(), Error>) -> Result<f64, Error> {
    let mut runs = Vec::new();
    for _ in 0..15 {
        let (start, mut n) = (Instant::now(), 0u32);
        while start.elapsed() < Duration::from_millis(20) {
            f()?;
            n += 1;
        }
        runs.push(start.elapsed().as_secs_f64() * 1e6 / f64::from(n));
    }
    runs.sort_by(f64::total_cmp);
    Ok(runs.get(runs.len() / 2).copied().unwrap_or(f64::NAN))
}

/// Times every operation on the vaults built by `new`.
fn measure(new: fn() -> Result<SecretVault, Error>) -> Result<Vec<(String, f64)>, Error> {
    let mut v = new()?;
    let mut out = Vec::new();
    let k = v.generate_symmetric(32, Export::Allowed)?;
    let msg = [0u8; 64];
    let t = time(|| {
        let id = v.insert_symmetric(&[7; 32], Export::Never)?;
        v.remove(id)
    })?;
    out.push(("insert + remove, 32 bytes".to_owned(), t));
    let t = time(|| v.with_secret(k, |b| black_box(b.len())).map(|_| ()))?;
    out.push(("with_secret, 32 bytes".to_owned(), t));
    let t = time(|| {
        v.hmac(k, DigestAlgorithm::Sha256, &msg)
            .map(|m| drop(black_box(m)))
    })?;
    out.push(("hmac SHA-256, 64 bytes".to_owned(), t));
    for (name, alg) in [
        ("AES-256-GCM", AeadAlgorithm::AesGcm),
        ("ChaCha20-Poly1305", AeadAlgorithm::ChaCha20Poly1305),
    ] {
        let t = time(|| {
            v.seal(k, alg, &[1; 12], b"", &msg)
                .map(|c| drop(black_box(c)))
        })?;
        out.push((format!("seal {name}, 64 bytes"), t));
    }
    for alg in [
        SigningAlgorithm::Ed25519,
        SigningAlgorithm::Ed448,
        SigningAlgorithm::EcdsaP256Sha256,
        SigningAlgorithm::EcdsaP384Sha384,
        SigningAlgorithm::MlDsa(MlDsaParams::MlDsa44),
        SigningAlgorithm::MlDsa(MlDsaParams::MlDsa65),
        SigningAlgorithm::MlDsa(MlDsaParams::MlDsa87),
        SigningAlgorithm::SlhDsa(SlhDsaParams::Sha2_128f),
        SigningAlgorithm::SlhDsa(SlhDsaParams::Sha2_128s),
    ] {
        let id = v.generate_signing(alg)?;
        let t = time(|| v.sign(id, &msg).map(|s| drop(black_box(s))))?;
        out.push((format!("sign {alg:?}"), t));
    }
    Ok(out)
}

fn main() -> Result<(), Error> {
    let plain = measure(SecretVault::new)?;
    let encrypted = measure(SecretVault::encrypted)?;
    println!(
        "{:<34} {:>12} {:>12} {:>10}",
        "operation (µs)", "ordinary", "encrypted", "extra"
    );
    for ((name, a), (_, b)) in plain.iter().zip(&encrypted) {
        println!("{name:<34} {a:>12.2} {b:>12.2} {:>10.2}", b - a);
    }
    Ok(())
}
