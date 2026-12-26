//! Cost of `crypto_core::parallel` and of the hybrid KEM halves,
//! sequential against parallel (median microseconds per call).
//!
//! Gives the figures behind the cost estimates of `Parallelism::Auto`
//! (`docs/performance-x86_64.md`, "Parallelism inside one handshake").
//! Usage: `cargo run --release -p crypto-core --example parallel_speed`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::hint::black_box;
use std::time::{Duration, Instant};

use crypto_core::curve448::X448PrivateKey;
use crypto_core::curve25519::X25519PrivateKey;
use crypto_core::ec::{EcCurve, EcPrivateKey};
use crypto_core::parallel;
use crypto_core::pqc::hqc::{HqcDecapsKey, HqcParams};
use crypto_core::pqc::{HybridDecapsKey, HybridKemParams};

/// Median microseconds per call of `f` over about 0.5 s.
fn us(mut f: impl FnMut()) -> f64 {
    f();
    let mut s = Vec::new();
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(500) || s.len() < 11 {
        let t = Instant::now();
        f();
        s.push(t.elapsed());
    }
    s.sort();
    s[s.len() / 2].as_secs_f64() * 1e6
}

fn main() {
    println!("parallel::available = {}", parallel::available());
    println!(
        "{:<40} {:>10}",
        "join, empty jobs (spawn + join)",
        format!(
            "{:.1}",
            us(|| {
                black_box(parallel::join(true, || 1, || 2));
            })
        )
    );
    println!(
        "{:<40} {:>10}",
        "join, X25519 keygen on fresh thread",
        format!(
            "{:.1}",
            us(|| {
                black_box(parallel::join(
                    true,
                    || 1,
                    || X25519PrivateKey::generate().ok(),
                ));
            })
        )
    );
    let single = [
        ("x25519 keygen+derive", 0),
        ("x448 keygen+derive", 1),
        ("p256 keygen+ecdh", 2),
        ("p384 keygen+ecdh", 3),
    ];
    let x = X25519PrivateKey::generate().unwrap().public_key();
    let x4 = X448PrivateKey::generate().unwrap().public_key();
    let k2 = EcPrivateKey::generate(EcCurve::P256).unwrap();
    let k3 = EcPrivateKey::generate(EcCurve::P384).unwrap();
    let (p2, p3) = (k2.public_key(), k3.public_key());
    for (name, i) in single {
        let t = us(|| match i {
            0 => {
                black_box(
                    X25519PrivateKey::generate()
                        .unwrap()
                        .diffie_hellman(&x)
                        .ok(),
                );
            }
            1 => {
                black_box(X448PrivateKey::generate().unwrap().diffie_hellman(&x4).ok());
            }
            2 => {
                black_box(EcPrivateKey::generate(EcCurve::P256).unwrap().ecdh(p2).ok());
            }
            _ => {
                black_box(EcPrivateKey::generate(EcCurve::P384).unwrap().ecdh(p3).ok());
            }
        });
        println!("{name:<40} {t:>10.1}");
    }
    for p in [HqcParams::Hqc1, HqcParams::Hqc3, HqcParams::Hqc5] {
        let dk = HqcDecapsKey::generate(p).unwrap();
        let ek = dk.encaps_key();
        let (ct, _) = ek.encapsulate().unwrap();
        let g = us(|| {
            black_box(HqcDecapsKey::generate(p).ok());
        });
        let e = us(|| {
            black_box(ek.encapsulate().ok());
        });
        let d = us(|| {
            black_box(dk.decapsulate(&ct).ok());
        });
        println!(
            "{:<40} {g:>10.1} {e:>10.1} {d:>10.1}",
            format!("{p:?} keygen / encaps / decaps")
        );
    }
    println!("{:<40} {:>10} {:>10}", "hybrid (seq / par)", "seq", "par");
    for &p in HybridKemParams::ALL {
        let dk = HybridDecapsKey::generate(p).unwrap();
        let ek = dk.encaps_key().unwrap();
        let (ct, _) = ek.encapsulate().unwrap();
        for (op, i) in [("keygen", 0), ("encaps", 1), ("decaps", 2)] {
            let run = |par: bool| {
                us(|| match i {
                    0 => {
                        black_box(HybridDecapsKey::generate_with(p, par).ok());
                    }
                    1 => {
                        black_box(ek.encapsulate_with(par).ok());
                    }
                    _ => {
                        black_box(dk.decapsulate_with(&ct, par).ok());
                    }
                })
            };
            let (s, q) = (run(false), run(true));
            println!("{:<40} {s:>10.1} {q:>10.1}", format!("{} {op}", p.name()));
        }
    }
}
