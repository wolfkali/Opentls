//! Ephemeral test PKI for the façade tests: a CA and end-entity
//! certificates issued through the core crates at test time (keys generated
//! on every run, never committed), handed to the façade as PEM, plus an
//! in-memory pump between two I/O-free connections.

#![allow(dead_code)]

use crypto_core::ec::{EcCurve, EcPrivateKey};
use formats_store::der::Time;
use formats_store::key::PrivateKey;
use pki_x509::X509;
use pki_x509::issue::{CertBuilder, Issuer};
use pki_x509::name::{NameBuilder, StringMask};

pub(crate) const HOST: &str = "server.example";

/// PEM material of an end entity.
pub(crate) struct Pem {
    /// Certificate chain (end entity only).
    pub(crate) chain: String,
    /// Unencrypted PKCS#8 private key.
    pub(crate) key: String,
    /// Same key, unencrypted PKCS#8 DER.
    pub(crate) key_der: Vec<u8>,
    /// Same key, PBES2-encrypted PEM (password `PASSWORD`).
    pub(crate) encrypted_key: String,
}

pub(crate) const PASSWORD: &[u8] = b"correct horse battery staple";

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

pub(crate) fn p256() -> PrivateKey {
    PrivateKey::Ec(EcPrivateKey::generate(EcCurve::P256).unwrap())
}

/// Test certificate authority.
pub(crate) struct Ca {
    cert: X509,
    key: PrivateKey,
}

impl Ca {
    pub(crate) fn new(name: &str) -> Self {
        let key = p256();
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

    /// CA certificate (PEM).
    pub(crate) fn pem(&self) -> String {
        self.cert.to_pem().unwrap()
    }

    /// End entity for `san` (`DNS:…`), usage `eku` (`serverAuth`,
    /// `clientAuth`), valid one day from one minute ago.
    pub(crate) fn issue(&self, san: &str, eku: &str) -> Pem {
        self.issue_with_key(san, eku, p256())
    }

    /// As [`Self::issue`], for the end-entity key `key`.
    pub(crate) fn issue_with_key(&self, san: &str, eku: &str, key: PrivateKey) -> Pem {
        self.issue_with_extensions(san, eku, key, &[])
    }

    /// As [`Self::issue_with_key`], with the `extra` extensions (OpenSSL
    /// configuration syntax).
    pub(crate) fn issue_with_extensions(
        &self,
        san: &str,
        eku: &str,
        key: PrivateKey,
        extra: &[(&str, &str)],
    ) -> Pem {
        let now = Time::now().unwrap().unix();
        let ca = self.cert.cert().unwrap();
        let mut b = CertBuilder {
            serial: vec![2],
            issuer: ca.subject.raw.to_vec(),
            subject: dn("entity"),
            not_before: Time::from_unix(now - 60).unwrap(),
            not_after: Time::from_unix(now + 86_400).unwrap(),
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
            ])
            .into_iter()
            .chain(entries(extra))
            .collect::<Vec<_>>(),
            Issuer::Ca(&self.cert),
        )
        .unwrap();
        let cert = b.sign(&self.key, None).unwrap();
        let params = formats_store::pkcs5::Pbes2Params::openssl_default();
        Pem {
            chain: cert.to_pem().unwrap(),
            key: String::from_utf8(key.to_pem().unwrap().expose_secret().to_vec()).unwrap(),
            key_der: key.to_der().unwrap().expose_secret().to_vec(),
            encrypted_key: String::from_utf8(
                key.to_encrypted_pem(PASSWORD, &params)
                    .unwrap()
                    .expose_secret()
                    .to_vec(),
            )
            .unwrap(),
        }
    }

    /// Server identity for [`HOST`].
    pub(crate) fn server(&self) -> opentls::Identity {
        let p = self.issue(&format!("DNS:{HOST}"), "serverAuth");
        opentls::Identity::from_pem(p.chain.as_bytes(), p.key.as_bytes()).unwrap()
    }

    /// Client identity.
    pub(crate) fn client(&self) -> opentls::Identity {
        let p = self.issue("DNS:client.example", "clientAuth");
        opentls::Identity::from_pem(p.chain.as_bytes(), p.key.as_bytes()).unwrap()
    }

    /// Anchors made of this CA.
    pub(crate) fn anchors(&self) -> opentls::TrustStore {
        opentls::TrustStore::from_pem(self.pem().as_bytes()).unwrap()
    }
}

/// I/O-free endpoint (façade or core connection).
pub(crate) trait Endpoint {
    fn take(&mut self) -> Vec<u8>;
    /// Feeds `data`; returns the first error, as text plus façade error if any.
    fn feed(&mut self, data: &[u8]) -> Result<(), String>;
}

macro_rules! endpoint {
    ($t:ty) => {
        impl Endpoint for $t {
            fn take(&mut self) -> Vec<u8> {
                self.take_tls()
            }
            fn feed(&mut self, data: &[u8]) -> Result<(), String> {
                let mut off = 0;
                while off < data.len() {
                    let n = self.read_tls(&data[off..]);
                    off += n;
                    self.process().map_err(|e| e.to_string())?;
                    if n == 0 {
                        break;
                    }
                }
                Ok(())
            }
        }
    };
}

endpoint!(opentls::ClientConnection);
endpoint!(opentls::ServerConnection);
endpoint!(tls_proto::client::ClientConnection);
endpoint!(tls_proto::server::ServerConnection);

/// Shuttles bytes until nothing moves; returns the first error of each side.
pub(crate) fn pump(
    a: &mut dyn Endpoint,
    b: &mut dyn Endpoint,
) -> (Result<(), String>, Result<(), String>) {
    let (mut ra, mut rb) = (Ok(()), Ok(()));
    for _ in 0..64 {
        let to_b = a.take();
        let to_a_first = !to_b.is_empty();
        if to_a_first && let Err(e) = b.feed(&to_b) {
            rb = rb.and(Err(e));
        }
        let to_a = b.take();
        if !to_a.is_empty()
            && let Err(e) = a.feed(&to_a)
        {
            ra = ra.and(Err(e));
        }
        if to_b.is_empty() && to_a.is_empty() {
            break;
        }
    }
    (ra, rb)
}
