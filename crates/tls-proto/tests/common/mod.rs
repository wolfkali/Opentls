//! Ephemeral test PKI (CA and certificates issued by `pki-x509`, keys
//! generated on every run, never written anywhere but the tests'
//! temporary directory) and in-memory connection helpers.

#![allow(dead_code)]

use crypto_core::curve25519::Ed25519PrivateKey;
use crypto_core::ec::{EcCurve, EcPrivateKey};
use crypto_core::pqc::{MlDsaParams, MlDsaPrivateKey, SlhDsaParams, SlhDsaPrivateKey};
use formats_store::der::Time;
use formats_store::key::PrivateKey;
use pki_x509::X509;
use pki_x509::issue::{CertBuilder, Issuer};
use pki_x509::name::{NameBuilder, StringMask};
use pki_x509::verify::TrustStore;
use std::sync::Arc;
use tls_proto::client::ClientConnection;
use tls_proto::server::ServerConnection;
use tls_proto::sign::{CertifiedKey, LocalSigningKey};

/// Key family.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Kind {
    P256,
    P384,
    Ed25519,
    MlDsa65,
    SlhDsa(SlhDsaParams),
    Rsa2048,
    /// Composite ML-DSA (RFC 10073).
    Composite(crypto_core::pqc::CompositeMlDsaParams),
    /// FN-DSA (experimental, provisional identifiers).
    FnDsa(crypto_core::pqc::FnDsaParams),
}

pub(crate) fn key(kind: Kind) -> PrivateKey {
    match kind {
        Kind::P256 => PrivateKey::Ec(EcPrivateKey::generate(EcCurve::P256).unwrap()),
        Kind::P384 => PrivateKey::Ec(EcPrivateKey::generate(EcCurve::P384).unwrap()),
        Kind::Ed25519 => PrivateKey::Ed25519(Box::new(Ed25519PrivateKey::generate().unwrap())),
        Kind::MlDsa65 => {
            PrivateKey::MlDsa(MlDsaPrivateKey::generate(MlDsaParams::MlDsa65).unwrap())
        }
        Kind::SlhDsa(p) => PrivateKey::SlhDsa(SlhDsaPrivateKey::generate(p).unwrap()),
        Kind::Rsa2048 => {
            PrivateKey::Rsa(crypto_core::rsa::RsaPrivateKey::generate(2048, &[1, 0, 1]).unwrap())
        }
        Kind::Composite(p) => {
            PrivateKey::generate(formats_store::key::KeySpec::CompositeMlDsa(p)).unwrap()
        }
        Kind::FnDsa(p) => PrivateKey::generate(formats_store::key::KeySpec::FnDsa(p)).unwrap(),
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

fn entries(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
        .collect()
}

/// Test certificate authority.
pub(crate) struct Ca {
    pub(crate) cert: X509,
    pub(crate) key: PrivateKey,
}

impl Ca {
    pub(crate) fn new(name: &str) -> Self {
        Self::new_with(name, Kind::P256)
    }

    /// Self-signed CA whose key is of family `kind`.
    pub(crate) fn new_with(name: &str, kind: Kind) -> Self {
        let key = key(kind);
        let spki = key.public_key().to_der().unwrap();
        let now = Time::now().unwrap().unix();
        let mut b = CertBuilder {
            serial: vec![1],
            issuer: dn(name),
            subject: dn(name),
            not_before: Time::from_unix(now - 3600).unwrap(),
            not_after: Time::from_unix(now + 86_400).unwrap(),
            spki: spki.clone(),
            extensions: Vec::new(),
            force_v1: false,
        };
        b.add_extensions(
            &entries(&[
                ("basicConstraints", "critical,CA:TRUE"),
                ("keyUsage", "critical,keyCertSign,cRLSign"),
                ("subjectKeyIdentifier", "hash"),
            ]),
            Issuer::SelfIssued { issuer_spki: &spki },
        )
        .unwrap();
        let cert = b.sign(&key, None).unwrap();
        Self { cert, key }
    }

    /// End-entity certificate for `san` ("DNS:…"), usage `eku`.
    pub(crate) fn issue(
        &self,
        kind: Kind,
        san: &str,
        eku: &str,
        validity: (i64, i64),
    ) -> (X509, PrivateKey) {
        self.issue_with(kind, san, eku, validity, &[])
    }

    /// Like [`Self::issue`], with the extra extensions `extra` (name,
    /// `X509V3_EXT_conf` value).
    pub(crate) fn issue_with(
        &self,
        kind: Kind,
        san: &str,
        eku: &str,
        validity: (i64, i64),
        extra: &[(&str, &str)],
    ) -> (X509, PrivateKey) {
        let key = key(kind);
        let now = Time::now().unwrap().unix();
        let ca = self.cert.cert().unwrap();
        let mut b = CertBuilder {
            serial: vec![2],
            issuer: ca.subject.raw.to_vec(),
            subject: dn("entity"),
            not_before: Time::from_unix(now + validity.0).unwrap(),
            not_after: Time::from_unix(now + validity.1).unwrap(),
            spki: key.public_key().to_der().unwrap(),
            extensions: Vec::new(),
            force_v1: false,
        };
        b.add_extensions(
            &entries(&[
                ("basicConstraints", "critical,CA:FALSE"),
                ("keyUsage", "critical,digitalSignature"),
                ("extendedKeyUsage", eku),
                ("subjectAltName", san),
                ("authorityKeyIdentifier", "keyid"),
            ]),
            Issuer::Ca(&self.cert),
        )
        .unwrap();
        b.add_extensions(&entries(extra), Issuer::Ca(&self.cert))
            .unwrap();
        (b.sign(&self.key, None).unwrap(), key)
    }

    pub(crate) fn store(&self) -> TrustStore {
        let mut s = TrustStore::new();
        s.add(self.cert.clone());
        s
    }

    /// Certificate ready for TLS (chain of the end entity only).
    pub(crate) fn certified(&self, kind: Kind, san: &str, eku: &str) -> Arc<CertifiedKey> {
        let (cert, key) = self.issue(kind, san, eku, (-60, 86_400));
        Arc::new(
            CertifiedKey::new(
                vec![cert.der().to_vec()],
                Arc::new(LocalSigningKey::new(key).unwrap()),
            )
            .unwrap(),
        )
    }
}

/// Shuttles bytes until stable; returns the first
/// error on each side.
pub(crate) fn pump(
    c: &mut ClientConnection,
    s: &mut ServerConnection,
) -> (Result<(), tls_proto::Error>, Result<(), tls_proto::Error>) {
    let (mut rc, mut rs) = (Ok(()), Ok(()));
    for _ in 0..64 {
        let mut moved = false;
        let to_s = c.take_tls();
        if !to_s.is_empty() {
            moved = true;
            let mut off = 0;
            while off < to_s.len() {
                let n = s.read_tls(&to_s[off..]);
                off += n;
                if let Err(e) = s.process() {
                    rs = rs.and(Err(e));
                    break;
                }
                if n == 0 {
                    break;
                }
            }
        }
        let to_c = s.take_tls();
        if !to_c.is_empty() {
            moved = true;
            let mut off = 0;
            while off < to_c.len() {
                let n = c.read_tls(&to_c[off..]);
                off += n;
                if let Err(e) = c.process() {
                    rc = rc.and(Err(e));
                    break;
                }
                if n == 0 {
                    break;
                }
            }
        }
        if !moved {
            break;
        }
    }
    (rc, rs)
}
