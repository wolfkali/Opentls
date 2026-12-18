//! In-process test PKI (unit tests only): Ed25519 keys and certificates
//! built with [`crate::issue::CertBuilder`], no `openssl` needed.

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use formats_store::der::Time;
use formats_store::key::{KeySpec, PrivateKey};

use crate::X509;
use crate::issue::{CertBuilder, Issuer};
use crate::name::{NameBuilder, StringMask};

/// Usual CA extensions.
pub(crate) const CA: &[(&str, &str)] = &[
    ("basicConstraints", "critical,CA:TRUE"),
    ("keyUsage", "critical,keyCertSign,cRLSign"),
    ("subjectKeyIdentifier", "hash"),
    ("authorityKeyIdentifier", "keyid"),
];

/// Usual server leaf extensions.
pub(crate) const LEAF: &[(&str, &str)] = &[
    ("basicConstraints", "CA:FALSE"),
    ("keyUsage", "critical,digitalSignature"),
    ("extendedKeyUsage", "serverAuth"),
    ("subjectAltName", "DNS:leaf.example"),
    ("authorityKeyIdentifier", "keyid"),
];

/// Fresh Ed25519 key.
pub(crate) fn key() -> PrivateKey {
    PrivateKey::generate(KeySpec::Ed25519).unwrap()
}

/// `CN=<cn>` name DER.
pub(crate) fn dn(cn: &str) -> Vec<u8> {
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

/// Certificate `CN=<cn>` for `k`, issued by `issuer` (self-signed if
/// `None`), valid from one day ago for one year.
pub(crate) fn cert(
    cn: &str,
    k: &PrivateKey,
    issuer: Option<(&X509, &PrivateKey)>,
    exts: &[(&str, &str)],
    serial: u8,
) -> X509 {
    let now = Time::now().unwrap().unix();
    let spki = k.public_key().to_der().unwrap();
    let issuer_name = match issuer {
        Some((x, _)) => x.cert().unwrap().subject.raw.to_vec(),
        None => dn(cn),
    };
    let mut b = CertBuilder {
        serial: vec![serial],
        issuer: issuer_name,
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

/// Root → intermediate → leaf: (root, intermediate, leaf).
pub(crate) fn chain() -> (X509, X509, X509) {
    let (c, _) = chain_with_keys();
    (c[0].clone(), c[1].clone(), c[2].clone())
}

/// Root → intermediate → leaf with their keys.
pub(crate) fn chain_with_keys() -> ([X509; 3], [PrivateKey; 3]) {
    let (rk, ik, lk) = (key(), key(), key());
    let root = cert("Root", &rk, None, CA, 1);
    let int = cert("Int", &ik, Some((&root, &rk)), CA, 2);
    let leaf = cert("leaf.example", &lk, Some((&int, &ik)), LEAF, 3);
    ([root, int, leaf], [rk, ik, lk])
}
