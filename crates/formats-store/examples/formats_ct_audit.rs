//! Statistical constant-time audit of `formats-store` (*dudect*
//! method, Reparaz et al., DATE 2017; same protocol as
//! `crypto-core/examples/ct_audit.rs`).
//!
//! Class 0: fixed content; class 1: random content, of the same
//! length. A Welch t-test compares the durations after cropping at
//! several percentiles; |t| > 4.5 signals a probable leak.
//!
//! Sections: Base64 (decoding and encoding of a 1,200-byte key
//! body), full PEM decoding into `SecretBytes`, reading of an X25519
//! PKCS#8 key (DER parsing + import, dominated by the parsing), PBES2
//! padding rejection (zero padding versus padding wrong in its first byte,
//! two failure classes that must be indistinguishable) and an A/A
//! control (two identical classes) that must stay below the threshold.
//!
//! Run: `cargo run --release -p formats-store --example formats_ct_audit
//! [-- <filter>]`.

#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::cast_possible_truncation
)]

use std::hint::black_box;
use std::time::Instant;

use formats_store::key::PrivateKey;
use formats_store::{base64, pem};

/// Deterministic generator (xorshift64*), for the inputs only.
struct Rng(u64);

impl Rng {
    /// Next step.
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    /// Fills `b` with pseudo-random bytes.
    fn fill(&mut self, b: &mut [u8]) {
        for x in b {
            *x = self.next() as u8;
        }
    }
}

/// Online statistics (Welford).
#[derive(Default, Clone, Copy)]
struct Stat {
    /// Count.
    n: f64,
    /// Mean.
    mean: f64,
    /// Sum of squared deviations.
    m2: f64,
}

impl Stat {
    /// Adds a sample.
    fn push(&mut self, x: f64) {
        self.n += 1.0;
        let d = x - self.mean;
        self.mean += d / self.n;
        self.m2 += d * (x - self.mean);
    }
    /// Unbiased variance.
    fn var(&self) -> f64 {
        if self.n > 1.0 {
            self.m2 / (self.n - 1.0)
        } else {
            0.0
        }
    }
}

/// Welch's t.
fn welch_t(a: &Stat, b: &Stat) -> f64 {
    let se = (a.var() / a.n + b.var() / b.n).sqrt();
    if se == 0.0 {
        0.0
    } else {
        (a.mean - b.mean) / se
    }
}

/// Measures `samples` executions (inputs prepared before timing).
fn audit<I>(
    name: &str,
    samples: usize,
    batch: usize,
    mut prepare: impl FnMut(u8, &mut Rng) -> I,
    mut run: impl FnMut(&I),
) {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let inputs: Vec<(u8, I)> = (0..samples)
        .map(|_| {
            let class = (rng.next() & 1) as u8;
            (class, prepare(class, &mut rng))
        })
        .collect();
    for (_, input) in inputs.iter().take(samples / 20) {
        run(black_box(input));
    }
    let mut meas: Vec<(u8, f64)> = Vec::with_capacity(samples);
    for (class, input) in &inputs {
        let t = Instant::now();
        for _ in 0..batch {
            run(black_box(input));
        }
        meas.push((*class, t.elapsed().as_nanos() as f64));
    }
    let mut sorted: Vec<f64> = meas.iter().map(|m| m.1).collect();
    sorted.sort_by(f64::total_cmp);
    let mut worst: f64 = 0.0;
    let mut delta = 0.0;
    for pct in [1.0, 0.99, 0.95, 0.9, 0.75, 0.5] {
        let idx = ((sorted.len() as f64 - 1.0) * pct) as usize;
        let cut = sorted.get(idx).copied().unwrap_or(f64::MAX);
        let mut s = [Stat::default(); 2];
        for &(c, x) in &meas {
            if x <= cut {
                s[usize::from(c)].push(x);
            }
        }
        let t = welch_t(&s[0], &s[1]);
        if t.abs() > worst.abs() {
            worst = t;
            delta = 100.0 * (s[1].mean - s[0].mean) / s[0].mean.max(1.0);
        }
    }
    let verdict = if worst.abs() > 4.5 {
        "PROBABLE LEAK"
    } else {
        "ok"
    };
    println!(
        "{name:<44} |t| = {:>6.2}  Δ = {delta:+.3} %  {verdict}",
        worst.abs()
    );
}

/// Size of the audited "key body" (order of magnitude of an RSA key).
const KEY_LEN: usize = 1200;

/// Bytes of the class: fixed (class 0, always the same) or
/// random (class 1, new at each measurement).
fn key_bytes(class: u8, rng: &mut Rng) -> Vec<u8> {
    let mut k = vec![0u8; KEY_LEN];
    if class == 1 {
        rng.fill(&mut k);
    } else {
        Rng(42).fill(&mut k);
    }
    k
}

fn main() {
    let filter = std::env::args().nth(1).unwrap_or_default();
    let on = |name: &str| name.contains(filter.as_str());
    const N: usize = 200_000;

    if on("base64") {
        audit(
            "base64::decode (fixed / random)",
            N,
            1,
            |c, r| base64::encode_to_string(&key_bytes(c, r)),
            |s| {
                let mut out = [0u8; KEY_LEN];
                black_box(base64::decode(black_box(s.as_bytes()), &mut out)).ok();
            },
        );
        audit("base64::encode (fixed / random)", N, 1, key_bytes, |k| {
            let mut out = [0u8; KEY_LEN / 3 * 4];
            black_box(base64::encode(black_box(k), &mut out)).ok();
        });
        audit(
            "A/A control: base64::decode (random / random)",
            N,
            1,
            |_, r| base64::encode_to_string(&key_bytes(1, r)),
            |s| {
                let mut out = [0u8; KEY_LEN];
                black_box(base64::decode(black_box(s.as_bytes()), &mut out)).ok();
            },
        );
    }
    if on("pkcs8") {
        audit(
            "PrivateKey::from_der X25519 (fixed / random)",
            N,
            1,
            |c, r| {
                let mut k = [0u8; 32];
                if c == 1 {
                    r.fill(&mut k);
                } else {
                    Rng(7).fill(&mut k);
                }
                let key = crypto_core::curve25519::X25519PrivateKey::from_bytes(&k);
                PrivateKey::X25519(Box::new(key)).to_der().unwrap()
            },
            |der| {
                black_box(PrivateKey::from_der(black_box(der.expose_secret()))).ok();
            },
        );
    }
    if on("pkcs5") {
        use crypto_core::cipher::Aes;
        use crypto_core::cipher::pbes2_cbc;
        use formats_store::pkcs5::{self, Cipher, DecryptLimits, Kdf, Pbes2, Prf};
        let salt = [1u8; 16];
        let iv = [2u8; 16];
        let mut key = [0u8; 16];
        crypto_core::kdf::pbkdf2_hmac(
            crypto_core::digest::DigestAlgorithm::Sha256,
            b"pw",
            &salt,
            1,
            &mut key,
        )
        .unwrap();
        let aes = Aes::new(&key).unwrap();
        let params = Pbes2 {
            kdf: Kdf::Pbkdf2 {
                prf: Prf::HmacSha256,
                iterations: 1,
            },
            salt: &salt,
            cipher: Cipher::Aes128Cbc,
            iv: &iv,
        };
        audit(
            "pkcs5 invalid padding (zero / wrong first byte)",
            N,
            1,
            |c, r| {
                let mut blocks = [[0u8; 16]; 4];
                for b in &mut blocks {
                    r.fill(b);
                }
                let last = &mut blocks[3];
                if c == 0 {
                    last[15] = 0;
                } else {
                    last[15] = 16;
                    last[0] = 15;
                }
                let mut chain = iv;
                pbes2_cbc::encrypt(&aes, &mut chain, &mut blocks);
                blocks.concat()
            },
            |ct| {
                let lim = DecryptLimits::default();
                black_box(pkcs5::decrypt(&params, b"pw", black_box(ct), &lim)).ok();
            },
        );
    }
    if on("pem") {
        audit(
            "pem::parse + decode_secret (fixed / random)",
            N / 4,
            1,
            |c, r| pem::encode_secret("PRIVATE KEY", &key_bytes(c, r)).unwrap(),
            |p| {
                let (b, _) = pem::parse(black_box(p.expose_secret())).unwrap();
                black_box(b.decode_secret()).ok();
            },
        );
    }
}
