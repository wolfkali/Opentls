//! Dependency-free `formats-store` benchmarks (`std::time` clock): DER
//! walk of a certificate-sized structure, PEM decoding, PKCS#8 and SPKI
//! reading, PKCS#12 reading with low PBKDF2 iteration counts (parsing
//! cost, not derivation cost).
//!
//! Usage: `cargo bench -p formats-store [filter]` (the filter keeps the
//! measurements whose name contains it).

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::missing_docs_in_private_items,
    missing_docs
)]

use std::hint::black_box;
use std::time::{Duration, Instant};

use crypto_core::curve25519::Ed25519PrivateKey;
use crypto_core::ec::{EcCurve, EcPrivateKey};
use formats_store::decoder::{self, LoadOptions};
use formats_store::der::Reader;
use formats_store::key::{PrivateKey, PublicKey};
use formats_store::pkcs5::{Cipher, Kdf, Pbes2Params, Prf};
use formats_store::pkcs12::{self, ExportParams, MacParams, ParseOptions};
use formats_store::{oid, pem};

/// Target duration per measurement.
const TARGET: Duration = Duration::from_secs(2);

/// Runs `f` until `TARGET` (after one warm-up iteration) and prints the
/// median time per iteration.
fn bench(filter: &str, name: &str, mut f: impl FnMut()) {
    if !name.contains(filter) {
        return;
    }
    f();
    let mut samples = Vec::new();
    let start = Instant::now();
    while start.elapsed() < TARGET || samples.len() < 5 {
        let t = Instant::now();
        for _ in 0..16 {
            f();
        }
        samples.push(t.elapsed() / 16);
        if samples.len() >= 100_000 {
            break;
        }
    }
    samples.sort();
    let med = samples[samples.len() / 2];
    println!("{name:<40} {:>10.2} µs", med.as_secs_f64() * 1e6);
}

/// DER TLV with a definite length.
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if content.len() < 0x80 {
        out.push(content.len() as u8);
    } else {
        let b = (content.len() as u32).to_be_bytes();
        let skip = b.iter().take_while(|&&x| x == 0).count();
        out.push(0x80 | (4 - skip) as u8);
        out.extend_from_slice(&b[skip..]);
    }
    out.extend_from_slice(content);
    out
}

/// Certificate-shaped structure (about 1.2 KB): names, validity, P-256
/// SPKI, six extensions, 256-byte signature.
fn cert_like(spki: &[u8]) -> Vec<u8> {
    let alg = tlv(
        0x30,
        &[tlv(0x06, oid::SHA256_WITH_RSA.as_bytes()), vec![0x05, 0x00]].concat(),
    );
    let rdn = |o: &[u8], v: &str| {
        tlv(
            0x31,
            &tlv(0x30, &[tlv(0x06, o), tlv(0x0C, v.as_bytes())].concat()),
        )
    };
    let name = tlv(
        0x30,
        &[
            rdn(&[0x55, 0x04, 0x06], "FR"),
            rdn(&[0x55, 0x04, 0x0A], "Example Organisation"),
            rdn(&[0x55, 0x04, 0x0B], "Benchmarks"),
            rdn(&[0x55, 0x04, 0x03], "www.example.org"),
        ]
        .concat(),
    );
    let validity = tlv(
        0x30,
        &[tlv(0x17, b"260101000000Z"), tlv(0x17, b"270101000000Z")].concat(),
    );
    let ext = |n: u8, len: usize| {
        tlv(
            0x30,
            &[
                tlv(0x06, &[0x55, 0x1D, n]),
                tlv(0x04, &tlv(0x04, &vec![0xA5; len])),
            ]
            .concat(),
        )
    };
    let exts = tlv(
        0xA3,
        &tlv(
            0x30,
            &[
                ext(15, 4),
                ext(19, 8),
                ext(37, 24),
                ext(17, 120),
                ext(14, 22),
                ext(35, 24),
            ]
            .concat(),
        ),
    );
    let tbs = tlv(
        0x30,
        &[
            tlv(0xA0, &[0x02, 0x01, 0x02]),
            tlv(0x02, &[0x11; 20]),
            alg.clone(),
            name.clone(),
            validity,
            name,
            spki.to_vec(),
            exts,
        ]
        .concat(),
    );
    tlv(
        0x30,
        &[tbs, alg, tlv(0x03, &[&[0u8][..], &[0x5A; 256]].concat())].concat(),
    )
}

/// Walks every element, entering the constructed ones.
fn walk(mut r: Reader<'_>) -> usize {
    let mut n = 0;
    while !r.is_empty() {
        let t = r.read_tlv().unwrap();
        n += 1;
        if t.tag.is_constructed() {
            n += walk(r.enter(&t).unwrap());
        } else if let Ok(o) = t.as_oid() {
            n += usize::from(o.info().is_some());
        }
    }
    n
}

fn main() {
    let filter = std::env::args()
        .skip(1)
        .find(|a| !a.starts_with('-'))
        .unwrap_or_default();

    let ec = PrivateKey::Ec(EcPrivateKey::generate(EcCurve::P256).unwrap());
    let ed = PrivateKey::Ed25519(Box::new(Ed25519PrivateKey::from_seed(&[3; 32])));
    let spki = ec.public_key().to_der().unwrap();
    let cert = cert_like(&spki);
    let cert_pem = pem::encode_public("CERTIFICATE", &cert).unwrap();
    let ec_der = ec.to_der().unwrap();
    let ec_pem = ec.to_pem().unwrap();
    let ed_der = ed.to_der().unwrap();
    let spki_pem = ec.public_key().to_pem().unwrap();

    bench(&filter, "der/walk certificate-like", || {
        black_box(walk(Reader::new(black_box(&cert))));
    });
    bench(&filter, "pem/decode certificate", || {
        let (b, _) = pem::parse(black_box(cert_pem.as_bytes())).unwrap();
        black_box(b.decode_public().unwrap());
    });
    bench(&filter, "pkcs8/read P-256", || {
        black_box(PrivateKey::from_der(black_box(ec_der.expose_secret())).unwrap());
    });
    bench(&filter, "pkcs8/read Ed25519", || {
        black_box(PrivateKey::from_der(black_box(ed_der.expose_secret())).unwrap());
    });
    bench(&filter, "pkcs8/read P-256 PEM", || {
        black_box(PrivateKey::from_pem(black_box(ec_pem.expose_secret())).unwrap());
    });
    let multi = [
        ec_pem.expose_secret(),
        cert_pem.as_bytes(),
        spki_pem.as_bytes(),
    ]
    .concat();
    bench(&filter, "decoder/load key + cert + pubkey PEM", || {
        black_box(decoder::load(black_box(&multi), &LoadOptions::default()).unwrap());
    });
    bench(&filter, "spki/read P-256", || {
        black_box(PublicKey::from_der(black_box(&spki)).unwrap());
    });

    let pbe = Pbes2Params {
        kdf: Kdf::Pbkdf2 {
            prf: Prf::HmacSha256,
            iterations: 1,
        },
        cipher: Cipher::Aes256Cbc,
        salt_len: 16,
    };
    let params = ExportParams {
        key_pbe: Some(pbe),
        cert_pbe: Some(pbe),
        mac: Some(MacParams::Pbmac1 {
            prf: Prf::HmacSha256,
            iterations: 1,
            salt_len: 16,
        }),
    };
    let p12 = pkcs12::export(
        Some(&ec),
        None,
        &[&cert, &cert],
        Some("bench"),
        b"pw",
        &params,
    )
    .unwrap();
    bench(&filter, "pkcs12/parse key + 2 certs (1 it.)", || {
        black_box(
            pkcs12::parse(
                black_box(p12.expose_secret()),
                b"pw",
                &ParseOptions::default(),
            )
            .unwrap(),
        );
    });
}
