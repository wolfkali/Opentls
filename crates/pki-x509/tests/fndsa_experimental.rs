//! Experimental FN-DSA in X.509 (decisions.md §1.36): provisional private
//! OIDs (`formats_store::experimental`), **not interoperable**. Issuance,
//! CSR, chain verification behind the `VerifyParams::experimental_fn_dsa`
//! opt-in, refusal without it.
//!
//! No external oracle exists (no assigned OIDs, OpenSSL 4.0 lacks FN-DSA):
//! the round trips and cross-checks below are the tests.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use crypto_core::pqc::FnDsaParams;
use formats_store::der::Time;
use formats_store::key::{KeySpec, PrivateKey};
use formats_store::signature::SignatureAlgorithm;
use pki_x509::csr::RequestBuilder;
use pki_x509::issue::{CertBuilder, Issuer};
use pki_x509::name::{NameBuilder, StringMask};
use pki_x509::verify::{TrustStore, VerifyError, VerifyParams, verify};
use pki_x509::{Csr, X509};

const AT: i64 = 1_800_000_000;

fn at(experimental: bool) -> VerifyParams {
    VerifyParams {
        time: Some(Time::from_unix(AT).unwrap()),
        experimental_fn_dsa: experimental,
        ..VerifyParams::default()
    }
}

fn dn(cn: &str) -> Vec<u8> {
    let mut b = NameBuilder::new(StringMask::default());
    let o = formats_store::oid::from_openssl_name("CN").unwrap();
    b.push(
        formats_store::oid::ObjectIdentifier::from_content(&o).unwrap(),
        cn,
        false,
    )
    .unwrap();
    b.to_der().unwrap()
}

fn entries(e: &[(&str, &str)]) -> Vec<(String, String)> {
    e.iter()
        .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
        .collect()
}

fn cert(
    cn: &str,
    k: &PrivateKey,
    issuer: Option<(&X509, &PrivateKey)>,
    exts: &[(&str, &str)],
) -> X509 {
    let spki = k.public_key().to_der().unwrap();
    let mut b = CertBuilder {
        serial: vec![9],
        issuer: issuer.map_or_else(|| dn(cn), |(x, _)| x.cert().unwrap().subject.raw.to_vec()),
        subject: dn(cn),
        not_before: Time::from_unix(AT - 86_400).unwrap(),
        not_after: Time::from_unix(AT + 86_400).unwrap(),
        spki: spki.clone(),
        extensions: Vec::new(),
        force_v1: false,
    };
    match issuer {
        Some((x, ik)) => {
            b.add_extensions(&entries(exts), Issuer::Ca(x)).unwrap();
            b.sign(ik, None).unwrap()
        }
        None => {
            b.add_extensions(&entries(exts), Issuer::SelfIssued { issuer_spki: &spki })
                .unwrap();
            b.sign(k, None).unwrap()
        }
    }
}

const CA: &[(&str, &str)] = &[
    ("basicConstraints", "critical,CA:TRUE"),
    ("keyUsage", "critical,keyCertSign,cRLSign,digitalSignature"),
    ("subjectKeyIdentifier", "hash"),
];

const LEAF: &[(&str, &str)] = &[
    ("basicConstraints", "CA:FALSE"),
    ("keyUsage", "critical,digitalSignature"),
    ("subjectAltName", "DNS:leaf.example"),
    ("authorityKeyIdentifier", "keyid"),
];

/// FN-DSA-1024 root, FN-DSA-512 leaf: CSR, issuance, re-parsing, chain
/// verification only with the opt-in; a forged leaf fails even with it.
#[test]
fn fn_dsa_chain_requires_opt_in() {
    let rk = PrivateKey::generate(KeySpec::FnDsa(FnDsaParams::FnDsa1024)).unwrap();
    let lk = PrivateKey::generate(KeySpec::FnDsa(FnDsaParams::FnDsa512)).unwrap();

    let csr = RequestBuilder {
        subject: dn("leaf.example"),
    }
    .sign(&lk, None)
    .unwrap();
    let csr = Csr::from_der(csr.der().to_vec()).unwrap();
    let req = csr.request().unwrap();
    req.verify_signature().unwrap();
    assert_eq!(
        SignatureAlgorithm::from_algorithm(&req.signature_algorithm).unwrap(),
        SignatureAlgorithm::FnDsa(FnDsaParams::FnDsa512)
    );

    let root = cert("Root", &rk, None, CA);
    let leaf = cert("leaf.example", &lk, Some((&root, &rk)), LEAF);
    let reparsed = X509::from_der(leaf.der().to_vec()).unwrap();
    reparsed
        .cert()
        .unwrap()
        .verify_signature(&rk.public_key())
        .unwrap();
    let mut store = TrustStore::new();
    store.add(root.clone());

    let off = verify(&leaf, &[], &store, &at(false));
    assert!(!off.is_valid());
    assert_eq!(off.error, VerifyError::UNSUPPORTED_SIGNATURE_ALGORITHM);

    let on = verify(&leaf, &[], &store, &at(true));
    assert!(on.is_valid(), "{:?}", on.error);
    assert_eq!(on.chain.len(), 2);

    let forged = cert("leaf.example", &lk, Some((&root, &lk)), LEAF);
    assert!(!verify(&forged, &[], &store, &at(true)).is_valid());
}

/// A classical (ECDSA) CA issuing a certificate for an FN-DSA key: the
/// leaf's experimental key alone is enough to refuse the chain without the
/// opt-in.
#[test]
fn classical_ca_with_fn_dsa_leaf_key() {
    let rk = PrivateKey::generate(KeySpec::Ec(crypto_core::ec::EcCurve::P256)).unwrap();
    let lk = PrivateKey::generate(KeySpec::FnDsa(FnDsaParams::FnDsa512)).unwrap();
    let root = cert("Root", &rk, None, CA);
    let leaf = cert("leaf.example", &lk, Some((&root, &rk)), LEAF);
    let mut store = TrustStore::new();
    store.add(root);
    let off = verify(&leaf, &[], &store, &at(false));
    assert_eq!(off.error, VerifyError::UNSUPPORTED_SIGNATURE_ALGORITHM);
    assert!(verify(&leaf, &[], &store, &at(true)).is_valid());
}
