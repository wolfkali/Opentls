//! SP 800-90A DRBGs against the official NIST CAVP 14.3 vectors, and
//! properties of the process generator (`rand::bytes`).

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    missing_docs
)]

mod common;

use common::{hex, unhex};
use crypto_core::Error;
use crypto_core::digest::DigestAlgorithm;
use crypto_core::rand::{self, Drbg, DrbgKind, MAX_REQUEST_LEN};

const CAVP: &str = include_str!("data/drbg_cavp.txt");

/// Mechanism of the vector; `None` if the digest is retired from the
/// project (SHA-224, SHA-512/224, SHA-512/256: `docs/specs/decisions.md`
/// §1.12).
fn kind(mech: &str, alg: &str) -> Option<DrbgKind> {
    Some(match mech {
        "CTR_DRBG" => {
            let key_len = match &alg[..7] {
                "AES-128" => 16,
                "AES-192" => 24,
                "AES-256" => 32,
                other => panic!("{other}"),
            };
            DrbgKind::Ctr {
                key_len,
                use_df: alg.ends_with("use_df"),
            }
        }
        "Hash_DRBG" => DrbgKind::Hash(DigestAlgorithm::from_name(alg).ok()?),
        "HMAC_DRBG" => DrbgKind::Hmac(DigestAlgorithm::from_name(alg).ok()?),
        other => panic!("{other}"),
    })
}

/// Replays a vector: instantiation (e, n, p), then, in file order, reseeds
/// (er/ar), generations (a) and, in prediction-resistance mode, reseed
/// (epr, a) + generation without additional input. The output of the last
/// generation is compared.
fn run_vector(line: &str) -> Result<(), String> {
    let mut parts = line.split(' ');
    let (mode, mech, alg) = (
        parts.next().unwrap(),
        parts.next().unwrap(),
        parts.next().unwrap(),
    );
    let fields: Vec<(&str, Vec<u8>)> = parts
        .map(|f| {
            let (k, v) = f.split_once('=').unwrap();
            (k, if v == "-" { Vec::new() } else { unhex(v) })
        })
        .collect();
    let get = |i: usize, key: &str| {
        assert_eq!(fields[i].0, key, "{line}");
        fields[i].1.clone()
    };
    let (e, n, p) = (get(0, "e"), get(1, "n"), get(2, "p"));
    let expected = &fields.last().unwrap().1;
    let Some(kind) = kind(mech, alg) else {
        // Retired digest: its name is refused by the policy.
        assert!(matches!(
            DigestAlgorithm::from_name(alg),
            Err(crypto_core::Error::Prohibited { .. })
        ));
        return Ok(());
    };
    let drbg = Drbg::new(kind, &e, &n, &p);
    if alg == "SHA-1" {
        // SHA-1 refused as a DRBG base (§1.11).
        assert!(
            matches!(drbg, Err(crypto_core::Error::Prohibited { .. })),
            "{line}"
        );
        return Ok(());
    }
    let mut drbg = drbg.map_err(|err| format!("{err}"))?;
    let mut out = vec![0u8; expected.len()];
    let mut i = 3;
    while i < fields.len() - 1 {
        match fields[i].0 {
            "er" => {
                drbg.reseed(&fields[i].1, &get(i + 1, "ar")).unwrap();
                i += 2;
            }
            "a" if fields[i + 1].0 == "epr" => {
                drbg.reseed(&fields[i + 1].1, &fields[i].1).unwrap();
                drbg.generate(&mut out, &[]).unwrap();
                i += 2;
            }
            "a" => {
                drbg.generate(&mut out, &fields[i].1).unwrap();
                i += 1;
            }
            other => panic!("unexpected field {other}: {line}"),
        }
    }
    if hex(&out) == hex(expected) {
        Ok(())
    } else {
        Err(format!("{mode} {mech} {alg}"))
    }
}

#[test]
fn cavp_vectors() {
    let mut count = 0;
    let mut failures = Vec::new();
    for line in CAVP
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        count += 1;
        if let Err(e) = run_vector(line) {
            failures.push(e);
        }
    }
    assert_eq!(count, 240);
    assert!(
        failures.is_empty(),
        "{} failures: {failures:#?}",
        failures.len()
    );
}

#[test]
fn drbg_rejects_bad_parameters() {
    let e = [7u8; 48];
    // Entropy shorter than the security strength.
    assert!(Drbg::new(DrbgKind::Hmac(DigestAlgorithm::Sha256), &e[..31], &[], &[]).is_err());
    assert!(Drbg::new(DrbgKind::Hash(DigestAlgorithm::Sha512), &e[..31], &[], &[]).is_err());
    assert!(Drbg::new(DrbgKind::DEFAULT, &e[..31], &[], &[]).is_err());
    // Without derivation: entropy = exactly seedlen, no nonce.
    let no_df = DrbgKind::Ctr {
        key_len: 16,
        use_df: false,
    };
    assert!(Drbg::new(no_df, &e[..32], &[], &[]).is_ok());
    assert!(Drbg::new(no_df, &e[..33], &[], &[]).is_err());
    assert!(Drbg::new(no_df, &e[..32], &[1], &[]).is_err());
    // XOFs forbidden, out-of-spec AES key length.
    assert_eq!(
        Drbg::new(DrbgKind::Hmac(DigestAlgorithm::Shake128), &e, &[], &[]).unwrap_err(),
        Error::Unsupported
    );
    assert!(
        Drbg::new(
            DrbgKind::Ctr {
                key_len: 20,
                use_df: true
            },
            &e,
            &[],
            &[]
        )
        .is_err()
    );
    // Request too long.
    let mut d = Drbg::new(DrbgKind::DEFAULT, &e, &[], &[]).unwrap();
    let mut big = vec![0u8; MAX_REQUEST_LEN + 1];
    assert_eq!(d.generate(&mut big, &[]).unwrap_err(), Error::InvalidLength);
    assert!(d.generate(&mut big[..MAX_REQUEST_LEN], &[]).is_ok());
    assert_eq!(d.security_strength(), 256);
}

/// Any output length (partial blocks, batches) is a consistent prefix of
/// the stream: two identical DRBGs, one producing 1000 bytes at once, the
/// other also 1000 bytes → same bytes; and odd sizes do not panic.
#[test]
fn odd_output_lengths() {
    let e = [3u8; 48];
    for kind in [
        DrbgKind::DEFAULT,
        DrbgKind::Hash(DigestAlgorithm::Sha384),
        DrbgKind::Hmac(DigestAlgorithm::Sha3_256),
    ] {
        for len in [0usize, 1, 15, 16, 17, 511, 512, 513, 1000] {
            let mut a = Drbg::new(kind, &e, b"n", b"p").unwrap();
            let mut b = Drbg::new(kind, &e, b"n", b"p").unwrap();
            let mut x = vec![0u8; len];
            let mut y = vec![0u8; len];
            a.generate(&mut x, b"ad").unwrap();
            b.generate(&mut y, b"ad").unwrap();
            assert_eq!(x, y);
            // The state advances: the next request differs.
            if len >= 16 {
                let mut z = vec![0u8; len];
                a.generate(&mut z, b"ad").unwrap();
                assert_ne!(x, z);
            }
        }
    }
}

#[test]
fn process_rng_basics() {
    rand::self_test().unwrap();
    let mut a = [0u8; 64];
    let mut b = [0u8; 64];
    rand::bytes(&mut a).unwrap();
    rand::bytes(&mut b).unwrap();
    assert_ne!(a, b);
    rand::priv_bytes(&mut b).unwrap();
    assert_ne!(a, b);
    // Beyond one DRBG request: transparent splitting.
    let mut big = vec![0u8; 3 * MAX_REQUEST_LEN + 5];
    rand::bytes(&mut big).unwrap();
    assert!(big[3 * MAX_REQUEST_LEN..].iter().any(|&x| x != 0));
    rand::bytes(&mut []).unwrap();
    let mut os = [0u8; 32];
    rand::os_entropy(&mut os).unwrap();
    assert!(os.iter().any(|&x| x != 0));
}

#[test]
fn threads_have_independent_streams() {
    let outs: Vec<[u8; 32]> = std::thread::scope(|s| {
        let hs: Vec<_> = (0..8)
            .map(|_| {
                s.spawn(|| {
                    let mut o = [0u8; 32];
                    rand::bytes(&mut o).unwrap();
                    o
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    for i in 0..outs.len() {
        for j in i + 1..outs.len() {
            assert_ne!(outs[i], outs[j]);
        }
    }
}

/// Coarse statistical test (monobit + byte frequency) on 1 MiB.
#[test]
fn output_looks_uniform() {
    let mut buf = vec![0u8; 1 << 20];
    rand::bytes(&mut buf).unwrap();
    let ones: u64 = buf.iter().map(|b| u64::from(b.count_ones())).sum();
    let bits = (buf.len() * 8) as f64;
    // 6 standard deviations around the mean.
    assert!(((ones as f64) - bits / 2.0).abs() < 6.0 * (bits / 4.0).sqrt());
    let mut freq = [0u32; 256];
    for &b in &buf {
        freq[b as usize] += 1;
    }
    let exp = buf.len() as f64 / 256.0;
    let chi2: f64 = freq.iter().map(|&f| (f as f64 - exp).powi(2) / exp).sum();
    // 255 degrees of freedom: very loose threshold (p ≈ 1e-9).
    assert!(chi2 < 420.0, "chi2 = {chi2}");
}

/// Feature `fuzzing-rng`: the same seed replays the same public and private
/// streams; another seed gives other streams.
#[cfg(feature = "fuzzing-rng")]
#[test]
fn fuzzing_reset_is_deterministic() {
    let run = |seed: &[u8]| {
        rand::fuzzing_reset(seed).unwrap();
        let (mut a, mut b) = ([0u8; 48], [0u8; 48]);
        rand::bytes(&mut a).unwrap();
        rand::priv_bytes(&mut b).unwrap();
        assert_ne!(a, b);
        (a, b)
    };
    let x = run(b"seed one");
    assert_eq!(x, run(b"seed one"));
    assert_ne!(x, run(b"seed two"));
}
