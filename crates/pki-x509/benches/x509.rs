//! Dependency-free `pki-x509` benchmarks (`std::time` clock): certificate
//! parsing, 3-certificate chain verification (Ed25519 and P-256), hostname
//! matching, name canonicalisation and text display. The PKI is built in
//! memory with `CertBuilder`.
//!
//! Usage: `cargo bench -p pki-x509 [filter]` (the filter keeps the
//! measurements whose name contains it). With `PKI_BENCH_ITERS=n`, each
//! selected measurement runs exactly `n` iterations (stable instruction
//! counts for `perf stat` A/B comparisons).

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::missing_docs_in_private_items,
    missing_docs
)]

use std::hint::black_box;
use std::time::{Duration, Instant};

use crypto_core::ec::EcCurve;
use crypto_core::pqc::{MlDsaParams, SlhDsaParams};
use formats_store::der::Time;
use formats_store::key::{KeySpec, PrivateKey};
use pki_x509::X509;
use pki_x509::certificate::Certificate;
use pki_x509::issue::{CertBuilder, Issuer};
use pki_x509::name::{NameBuilder, StringMask};
use pki_x509::verify::{Parallelism, TrustStore, VerifyParams, verify};
use pki_x509::{display, hostname};

/// Target duration per measurement.
const TARGET: Duration = Duration::from_secs(1);

/// Runs `f` (after one warm-up) and prints the median time per iteration.
fn bench(filter: &str, name: &str, mut f: impl FnMut()) {
    if !name.contains(filter) {
        return;
    }
    f();
    if let Some(n) = std::env::var("PKI_BENCH_ITERS")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
    {
        let t = Instant::now();
        for _ in 0..n {
            f();
        }
        println!("{name:<40} {:>12.2?} / iter ({n} iters)", t.elapsed() / n);
        return;
    }
    let mut samples = Vec::new();
    let start = Instant::now();
    while start.elapsed() < TARGET || samples.len() < 5 {
        let t = Instant::now();
        f();
        samples.push(t.elapsed());
        if samples.len() >= 100_000 {
            break;
        }
    }
    samples.sort();
    let med = samples[samples.len() / 2];
    println!("{name:<40} {med:>12.2?} / iter ({} samples)", samples.len());
}

fn dn(cn: &str) -> Vec<u8> {
    let mut b = NameBuilder::new(StringMask::default());
    for (k, v) in [("C", "FR"), ("O", "OpenTLS Bench"), ("CN", cn)] {
        let o = formats_store::oid::from_openssl_name(k).unwrap();
        b.push(
            formats_store::oid::ObjectIdentifier::from_content(&o).unwrap(),
            v,
            false,
        )
        .unwrap();
    }
    b.to_der().unwrap()
}

fn cert(
    cn: &str,
    k: &PrivateKey,
    issuer: Option<(&X509, &PrivateKey)>,
    exts: &[(&str, &str)],
    serial: u8,
) -> X509 {
    let now = Time::now().unwrap().unix();
    let spki = k.public_key().to_der().unwrap();
    let mut b = CertBuilder {
        serial: vec![serial],
        issuer: issuer.map_or_else(|| dn(cn), |(x, _)| x.cert().unwrap().subject.raw.to_vec()),
        subject: dn(cn),
        not_before: Time::from_unix(now - 86_400).unwrap(),
        not_after: Time::from_unix(now + 365 * 86_400).unwrap(),
        spki: spki.clone(),
        extensions: Vec::new(),
        force_v1: false,
    };
    let entries: Vec<(String, String)> = exts
        .iter()
        .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
        .collect();
    match issuer {
        Some((x, ik)) => {
            b.add_extensions(&entries, Issuer::Ca(x)).unwrap();
            b.sign(ik, None).unwrap()
        }
        None => {
            b.add_extensions(&entries, Issuer::SelfIssued { issuer_spki: &spki })
                .unwrap();
            b.sign(k, None).unwrap()
        }
    }
}

const CA: &[(&str, &str)] = &[
    ("basicConstraints", "critical,CA:TRUE"),
    ("keyUsage", "critical,keyCertSign,cRLSign"),
    ("subjectKeyIdentifier", "hash"),
    ("authorityKeyIdentifier", "keyid"),
];

const LEAF: &[(&str, &str)] = &[
    ("basicConstraints", "CA:FALSE"),
    ("keyUsage", "critical,digitalSignature"),
    ("extendedKeyUsage", "serverAuth,clientAuth"),
    (
        "subjectAltName",
        "DNS:www.example.com,DNS:*.api.example.com,DNS:mail.example.com,IP:192.0.2.1",
    ),
    ("subjectKeyIdentifier", "hash"),
    ("authorityKeyIdentifier", "keyid"),
    ("certificatePolicies", "2.23.140.1.2.1"),
    ("crlDistributionPoints", "URI:http://crl.example.com/ca.crl"),
];

fn chain(spec: KeySpec) -> (X509, X509, X509) {
    let (rk, ik, lk) = (
        PrivateKey::generate(spec).unwrap(),
        PrivateKey::generate(spec).unwrap(),
        PrivateKey::generate(spec).unwrap(),
    );
    let root = cert("Bench Root", &rk, None, CA, 1);
    let int = cert("Bench Int", &ik, Some((&root, &rk)), CA, 2);
    let leaf = cert("www.example.com", &lk, Some((&int, &ik)), LEAF, 3);
    (root, int, leaf)
}

fn main() {
    let filter = std::env::args()
        .skip(1)
        .find(|a| !a.starts_with('-'))
        .unwrap_or_default();
    for (label, spec) in [
        ("ed25519", KeySpec::Ed25519),
        ("p256", KeySpec::Ec(EcCurve::P256)),
    ] {
        let (root, int, leaf) = chain(spec);
        let der = leaf.der().to_vec();
        bench(&filter, &format!("parse/certificate/{label}"), || {
            black_box(Certificate::parse(black_box(&der)).unwrap());
        });
        bench(&filter, &format!("parse/x509_from_der/{label}"), || {
            black_box(X509::from_der(black_box(der.clone())).unwrap());
        });
        // Baseline: the two signature verifications of the chain alone.
        let (lc, ic, rc) = (
            leaf.cert().unwrap(),
            int.cert().unwrap(),
            root.cert().unwrap(),
        );
        let (ik, rk) = (ic.public_key().unwrap(), rc.public_key().unwrap());
        bench(&filter, &format!("verify/signatures_only/{label}"), || {
            lc.verify_signature(black_box(&ik)).unwrap();
            ic.verify_signature(black_box(&rk)).unwrap();
        });
        let mut store = TrustStore::new();
        store.add(root.clone());
        let untrusted = [int.clone()];
        let params = VerifyParams::default();
        assert!(verify(&leaf, &untrusted, &store, &params).is_valid());
        bench(&filter, &format!("verify/chain3/{label}"), || {
            black_box(verify(black_box(&leaf), &untrusted, &store, &params));
        });
        let mut pp = VerifyParams::default();
        pp.flags.policy_check = true;
        pp.flags.x509_strict = true;
        bench(
            &filter,
            &format!("verify/chain3_strict_policy/{label}"),
            || {
                black_box(verify(black_box(&leaf), &untrusted, &store, &pp));
            },
        );
    }
    // Parallel chain signatures (VerifyParams::parallelism): sequential,
    // parallel and automatic, per key family (2 links each).
    for (label, spec) in [
        ("ed25519", KeySpec::Ed25519),
        (
            "rsa2048",
            KeySpec::Rsa {
                bits: 2048,
                pss: false,
            },
        ),
        ("p256", KeySpec::Ec(EcCurve::P256)),
        ("p384", KeySpec::Ec(EcCurve::P384)),
        ("mldsa65", KeySpec::MlDsa(MlDsaParams::MlDsa65)),
        ("mldsa87", KeySpec::MlDsa(MlDsaParams::MlDsa87)),
        ("slhdsa-sha2-128s", KeySpec::SlhDsa(SlhDsaParams::Sha2_128s)),
        ("slhdsa-sha2-128f", KeySpec::SlhDsa(SlhDsaParams::Sha2_128f)),
    ] {
        if !format!("verify/parallel/{label}").contains(&filter)
            && !filter.starts_with("verify/parallel/")
        {
            continue;
        }
        let (root, int, leaf) = chain(spec);
        let mut store = TrustStore::new();
        store.add(root);
        let untrusted = [int];
        for (mode, par) in [
            ("seq", Parallelism::Sequential),
            ("par", Parallelism::Parallel),
            ("auto", Parallelism::Auto),
        ] {
            let params = VerifyParams {
                parallelism: par,
                ..VerifyParams::default()
            };
            assert!(verify(&leaf, &untrusted, &store, &params).is_valid());
            bench(&filter, &format!("verify/parallel/{label}/{mode}"), || {
                black_box(verify(black_box(&leaf), &untrusted, &store, &params));
            });
        }
    }
    let (_, _, leaf) = chain(KeySpec::Ed25519);
    let c = leaf.cert().unwrap();
    bench(&filter, "hostname/check_dns/exact", || {
        black_box(hostname::check_dns(&c, black_box(b"mail.example.com"), 0));
    });
    bench(&filter, "hostname/check_dns/wildcard", || {
        black_box(hostname::check_dns(&c, black_box(b"v1.api.example.com"), 0));
    });
    bench(&filter, "hostname/check_dns/miss", || {
        black_box(hostname::check_dns(&c, black_box(b"other.example.org"), 0));
    });
    bench(&filter, "name/canonical", || {
        black_box(display::name_canonical(black_box(&c.subject)).unwrap());
    });
    bench(&filter, "display/x509_text", || {
        black_box(display::x509_text(black_box(&c), display::flags::DEFAULT).unwrap());
    });
}
