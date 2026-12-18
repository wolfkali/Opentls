//! X25519 / Ed25519 / X448 / Ed448 throughput (portable).

use std::time::Instant;

use crypto_core::curve448::{Ed448PrivateKey, Ed448Variant, X448PrivateKey};
use crypto_core::curve25519::{Ed25519PrivateKey, Ed25519Variant, X25519PrivateKey};

/// Operations per second of `f` over `n` calls.
fn rate(n: u32, f: &mut dyn FnMut()) -> f64 {
    let t = Instant::now();
    for _ in 0..n {
        f();
    }
    f64::from(n) / t.elapsed().as_secs_f64()
}

fn main() -> Result<(), crypto_core::Error> {
    let n = 500;
    let a = X25519PrivateKey::generate()?;
    let b = X25519PrivateKey::generate()?.public_key();
    let x = rate(n, &mut || {
        let _ = a.diffie_hellman(&b);
    });
    let k = Ed25519PrivateKey::generate()?;
    let pk = k.public_key();
    let msg = [7u8; 64];
    let sig = k.sign(&msg, Ed25519Variant::Pure)?;
    let s = rate(n, &mut || {
        let _ = k.sign(&msg, Ed25519Variant::Pure);
    });
    let v = rate(n, &mut || {
        let _ = pk.verify(&msg, &sig, Ed25519Variant::Pure);
    });
    println!("X25519 {x:>7.0}/s  Ed25519 sign {s:>7.0}/s  verify {v:>7.0}/s");
    let a = X448PrivateKey::generate()?;
    let b = X448PrivateKey::generate()?.public_key();
    let x = rate(n, &mut || {
        let _ = a.diffie_hellman(&b);
    });
    let k = Ed448PrivateKey::generate()?;
    let pk = k.public_key();
    let sig = k.sign(&msg, Ed448Variant::Pure(&[]))?;
    let s = rate(n, &mut || {
        let _ = k.sign(&msg, Ed448Variant::Pure(&[]));
    });
    let v = rate(n, &mut || {
        let _ = pk.verify(&msg, &sig, Ed448Variant::Pure(&[]));
    });
    println!("X448   {x:>7.0}/s  Ed448   sign {s:>7.0}/s  verify {v:>7.0}/s");
    Ok(())
}
