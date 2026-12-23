//! Block 4 of the high-level API (decisions.md §1.34): chain verification
//! for a purpose, alternative names, CRL and OCSP revocation status.
//!
//! The PKI (root, intermediate, leaves, CRLs, OCSP responses) is generated
//! at test time through the core crates; no key is committed.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, SystemTime};

use crypto_core::ec::{EcCurve, EcPrivateKey};
use formats_store::der::{self, BitStringOctets, Constructed, Primitive, Raw, Tag, Time};
use formats_store::key::PrivateKey;
use formats_store::signature::SignatureAlgorithm;
use opentls::{
    Certificate, CertificateChain, CertificateError, Crl, ErrorKind, OcspResponse, Purpose,
    RevocationReason, RevocationSource, RevocationStatus, SubjectAltName, TrustStore,
};
use pki_x509::X509;
use pki_x509::issue::{CertBuilder, Issuer};
use pki_x509::name::{NameBuilder, StringMask};
use pki_x509::ocsp::{CertId, CertIdHash, CertStatus, ResponseBuilder, SingleResponseSpec};

const DAY: i64 = 86_400;
const HOST: &str = "server.example";

fn now() -> i64 {
    Time::now().unwrap().unix()
}

fn t(s: i64) -> Time {
    Time::from_unix(s).unwrap()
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

fn p256() -> PrivateKey {
    PrivateKey::Ec(EcPrivateKey::generate(EcCurve::P256).unwrap())
}

/// Certificate `cn` for `key`, issued by `issuer` (self-signed if `None`).
fn issue(
    cn: &str,
    key: &PrivateKey,
    issuer: Option<(&X509, &PrivateKey)>,
    exts: &[(&str, &str)],
    serial: u8,
) -> X509 {
    let n = now();
    let spki = key.public_key().to_der().unwrap();
    let mut b = CertBuilder {
        serial: vec![serial],
        issuer: issuer.map_or_else(|| dn(cn), |(x, _)| x.cert().unwrap().subject.raw.to_vec()),
        subject: dn(cn),
        not_before: t(n - 3600),
        not_after: t(n + 30 * DAY),
        spki: spki.clone(),
        extensions: Vec::new(),
        force_v1: false,
    };
    let entries: Vec<(String, String)> = exts
        .iter()
        .map(|(a, v)| ((*a).to_owned(), (*v).to_owned()))
        .collect();
    match issuer {
        Some((x, k)) => {
            b.add_extensions(&entries, Issuer::Ca(x)).unwrap();
            b.sign(k, None).unwrap()
        }
        None => {
            b.add_extensions(&entries, Issuer::SelfIssued { issuer_spki: &spki })
                .unwrap();
            b.sign(key, None).unwrap()
        }
    }
}

const CA: &[(&str, &str)] = &[
    ("basicConstraints", "critical,CA:TRUE"),
    ("keyUsage", "critical,keyCertSign,cRLSign"),
    ("subjectKeyIdentifier", "hash"),
    ("authorityKeyIdentifier", "keyid"),
];

/// Root → intermediate → server leaf, with keys.
struct Pki {
    root: X509,
    root_key: PrivateKey,
    int: X509,
    int_key: PrivateKey,
    leaf: X509,
}

impl Pki {
    fn new() -> Self {
        let (root_key, int_key, leaf_key) = (p256(), p256(), p256());
        let root = issue("Root", &root_key, None, CA, 1);
        let int = issue("Intermediate", &int_key, Some((&root, &root_key)), CA, 2);
        let san =
            format!("DNS:{HOST},IP:192.0.2.1,email:ops@server.example,URI:https://server.example/");
        let leaf = issue(
            "leaf",
            &leaf_key,
            Some((&int, &int_key)),
            &[
                ("basicConstraints", "critical,CA:FALSE"),
                ("keyUsage", "critical,digitalSignature"),
                ("extendedKeyUsage", "serverAuth"),
                ("subjectAltName", &san),
                ("authorityKeyIdentifier", "keyid"),
            ],
            3,
        );
        Self {
            root,
            root_key,
            int,
            int_key,
            leaf,
        }
    }

    fn anchors(&self) -> TrustStore {
        TrustStore::from_pem(self.root.to_pem().unwrap().as_bytes()).unwrap()
    }

    fn chain(&self) -> CertificateChain {
        let pem = self.leaf.to_pem().unwrap() + &self.int.to_pem().unwrap();
        CertificateChain::from_pem(pem.as_bytes()).unwrap()
    }

    fn cert(x: &X509) -> Certificate {
        Certificate::from_der(x.der().to_vec()).unwrap()
    }

    /// CRL of the intermediate (signed by `key`), revoking `serials`.
    fn crl(&self, key: &PrivateKey, serials: &[u8], this: i64, next: Option<i64>) -> Crl {
        let alg = SignatureAlgorithm::default_for(&key.public_key()).unwrap();
        let alg_der = alg.to_der().unwrap();
        let time = |s: i64| der::to_vec(&t(s).encode_rfc5280()).unwrap();
        let int = |c: &[u8]| {
            der::to_vec(&Primitive {
                tag: Tag::INTEGER,
                content: c,
            })
            .unwrap()
        };
        let mut items = vec![
            int(&[1]),
            alg_der.clone(),
            self.int.cert().unwrap().subject.raw.to_vec(),
            time(this),
        ];
        if let Some(n) = next {
            items.push(time(n));
        }
        if !serials.is_empty() {
            // Entries with a keyCompromise reason code.
            let reason = [
                0x30, 0x0A, 0x06, 0x03, 0x55, 0x1D, 0x15, 0x04, 0x03, 0x0A, 0x01, 0x01,
            ];
            let entries: Vec<Vec<u8>> = serials
                .iter()
                .map(|s| {
                    let ext_list = seq(&[&reason[..]]);
                    seq(&[&int(&[*s]), &time(this), &ext_list])
                })
                .collect();
            let refs: Vec<&[u8]> = entries.iter().map(Vec::as_slice).collect();
            items.push(seq(&refs));
        }
        let refs: Vec<&[u8]> = items.iter().map(Vec::as_slice).collect();
        let tbs = seq(&refs);
        let sig = key.sign(&alg, &tbs).unwrap();
        let der = der::to_vec(&Constructed {
            tag: Tag::SEQUENCE,
            items: &[&Raw(&tbs), &Raw(&alg_der), &BitStringOctets(&sig)],
        })
        .unwrap();
        Crl::from_der(der).unwrap()
    }

    /// OCSP response about `subject` (issued by the intermediate), signed by
    /// `signer`.
    fn ocsp(
        &self,
        subject: &X509,
        signer: (&X509, &PrivateKey),
        status: CertStatus,
        this: i64,
        next: Option<i64>,
    ) -> OcspResponse {
        let id = CertId::new(
            CertIdHash::DEFAULT,
            &subject.cert().unwrap(),
            &self.int.cert().unwrap(),
        )
        .unwrap();
        let b = ResponseBuilder {
            responses: vec![SingleResponseSpec {
                cert_id: id,
                status,
                this_update: t(this),
                next_update: next.map(t),
                extensions: Vec::new(),
            }],
            ..ResponseBuilder::default()
        };
        let r = b.sign(signer.1, signer.0, None).unwrap();
        OcspResponse::from_der(r.der().to_vec()).unwrap()
    }
}

/// DER SEQUENCE of already encoded elements.
fn seq(items: &[&[u8]]) -> Vec<u8> {
    let raws: Vec<Raw<'_>> = items.iter().map(|i| Raw(i)).collect();
    let dyns: Vec<&dyn der::Encode> = raws.iter().map(|r| r as &dyn der::Encode).collect();
    der::to_vec(&Constructed {
        tag: Tag::SEQUENCE,
        items: &dyns,
    })
    .unwrap()
}

#[test]
fn chain_verification_by_purpose() {
    let pki = Pki::new();
    let anchors = pki.anchors();
    let chain = pki.chain();
    assert_eq!(chain.certificates().len(), 2);
    assert_eq!(chain.end_entity(), &Pki::cert(&pki.leaf));

    let v = chain
        .verify(&anchors, &Purpose::server(HOST), None)
        .unwrap();
    assert_eq!(v.certificates().len(), 3);
    assert_eq!(v.anchor(), Some(&Pki::cert(&pki.root)));
    chain
        .verify(&anchors, &Purpose::server("192.0.2.1"), None)
        .unwrap();
    chain.verify(&anchors, &Purpose::Any, None).unwrap();

    let reason = |r: opentls::Result<opentls::VerifiedChain>| r.unwrap_err().certificate_error();
    assert_eq!(
        reason(chain.verify(&anchors, &Purpose::server("other.example"), None)),
        Some(CertificateError::NameMismatch)
    );
    assert_eq!(
        reason(chain.verify(&anchors, &Purpose::Client, None)),
        Some(CertificateError::BadUsage)
    );
    let later = SystemTime::now() + Duration::from_secs(60 * 86_400);
    assert_eq!(
        reason(chain.verify(&anchors, &Purpose::server(HOST), Some(later))),
        Some(CertificateError::Expired)
    );
    assert_eq!(
        reason(chain.verify(&Pki::new().anchors(), &Purpose::server(HOST), None)),
        Some(CertificateError::UnknownIssuer)
    );
    // Missing intermediate.
    let leaf_only = CertificateChain::new(vec![Pki::cert(&pki.leaf)]).unwrap();
    assert_eq!(
        reason(leaf_only.verify(&anchors, &Purpose::Any, None)),
        Some(CertificateError::UnknownIssuer)
    );
    assert_eq!(
        chain
            .verify(&anchors, &Purpose::server(""), None)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
    // PEM round trip of the chain.
    let again = CertificateChain::from_pem(chain.to_pem().unwrap().as_bytes()).unwrap();
    assert_eq!(again, chain);
}

#[test]
fn alternative_names() {
    let pki = Pki::new();
    assert_eq!(
        Pki::cert(&pki.leaf).subject_alt_names().unwrap(),
        vec![
            SubjectAltName::Dns(HOST.to_owned()),
            SubjectAltName::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            SubjectAltName::Email("ops@server.example".to_owned()),
            SubjectAltName::Uri("https://server.example/".to_owned()),
        ]
    );
    assert!(Pki::cert(&pki.root).subject_alt_names().unwrap().is_empty());
}

#[test]
fn crl_status() {
    let pki = Pki::new();
    let (leaf, int) = (Pki::cert(&pki.leaf), Pki::cert(&pki.int));
    let n = now();
    let check = |crl: &Crl| RevocationStatus::check(&leaf, &int, RevocationSource::Crl(crl), None);

    let good = pki.crl(&pki.int_key, &[9], n - DAY, Some(n + DAY));
    assert_eq!(check(&good).unwrap(), RevocationStatus::Good);
    assert_eq!(good.issuer(), "CN=Intermediate");
    assert!(good.next_update().is_some_and(|u| u > good.this_update()));
    let pem = good.to_pem().unwrap();
    assert_eq!(Crl::from_pem(pem.as_bytes()).unwrap(), good);

    let revoked = pki.crl(&pki.int_key, &[3], n - DAY, Some(n + DAY));
    match check(&revoked).unwrap() {
        RevocationStatus::Revoked { reason, time } => {
            assert_eq!(reason, Some(RevocationReason::KeyCompromise));
            assert!(time < SystemTime::now());
        }
        other => panic!("expected revoked, got {other:?}"),
    }
    // In the past, before the revocation date, the CRL was not yet issued.
    let before = SystemTime::now() - Duration::from_secs(2 * 86_400);
    assert!(
        RevocationStatus::check(&leaf, &int, RevocationSource::Crl(&revoked), Some(before))
            .is_err()
    );

    let bad_status = |crl: &Crl| check(crl).unwrap_err().certificate_error();
    let stale = pki.crl(&pki.int_key, &[], n - 2 * DAY, Some(n - DAY));
    assert_eq!(
        bad_status(&stale),
        Some(CertificateError::BadStatusResponse)
    );
    let open = pki.crl(&pki.int_key, &[], n - DAY, None);
    assert_eq!(open.next_update(), None);
    assert_eq!(bad_status(&open), Some(CertificateError::BadStatusResponse));
    // Signed by the root under the intermediate's name.
    let forged = pki.crl(&pki.root_key, &[], n - DAY, Some(n + DAY));
    assert_eq!(
        bad_status(&forged),
        Some(CertificateError::BadStatusResponse)
    );
    // Tampered signature.
    let mut der = good.der().to_vec();
    let last = der.len() - 2;
    der[last] ^= 0x01;
    if let Ok(tampered) = Crl::from_der(der) {
        assert!(check(&tampered).is_err());
    }
    // The root is not the leaf's issuer.
    let root = Pki::cert(&pki.root);
    assert_eq!(
        RevocationStatus::check(&leaf, &root, RevocationSource::Crl(&good), None)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
}

#[test]
fn ocsp_status() {
    let pki = Pki::new();
    let (leaf, int) = (Pki::cert(&pki.leaf), Pki::cert(&pki.int));
    let n = now();
    let next = Some(n + DAY);
    let signer = (&pki.int, &pki.int_key);
    let check =
        |r: &OcspResponse| RevocationStatus::check(&leaf, &int, RevocationSource::Ocsp(r), None);

    let good = pki.ocsp(&pki.leaf, signer, CertStatus::Good, n - 60, next);
    assert_eq!(check(&good).unwrap(), RevocationStatus::Good);
    let revoked = pki.ocsp(
        &pki.leaf,
        signer,
        CertStatus::Revoked {
            time: t(n - DAY),
            reason: Some(4),
        },
        n - 60,
        next,
    );
    assert!(matches!(
        check(&revoked).unwrap(),
        RevocationStatus::Revoked {
            reason: Some(RevocationReason::Superseded),
            ..
        }
    ));
    let unknown = pki.ocsp(&pki.leaf, signer, CertStatus::Unknown, n - 60, next);
    assert_eq!(check(&unknown).unwrap(), RevocationStatus::Unknown);

    let bad = |r: &OcspResponse| check(r).unwrap_err().certificate_error();
    // Stale, without nextUpdate.
    let stale = pki.ocsp(
        &pki.leaf,
        signer,
        CertStatus::Good,
        n - 2 * DAY,
        Some(n - DAY),
    );
    assert_eq!(bad(&stale), Some(CertificateError::BadStatusResponse));
    let open = pki.ocsp(&pki.leaf, signer, CertStatus::Good, n - 60, None);
    assert_eq!(bad(&open), Some(CertificateError::BadStatusResponse));
    // Response about another certificate of the same issuer (wrong CertID).
    let other = issue(
        "other",
        &p256(),
        Some((&pki.int, &pki.int_key)),
        &[("basicConstraints", "CA:FALSE")],
        4,
    );
    let wrong = pki.ocsp(&other, signer, CertStatus::Good, n - 60, next);
    assert_eq!(bad(&wrong), Some(CertificateError::BadStatusResponse));
    // Signed by the root, which the intermediate did not delegate.
    let rogue = pki.ocsp(
        &pki.leaf,
        (&pki.root, &pki.root_key),
        CertStatus::Good,
        n - 60,
        next,
    );
    assert_eq!(bad(&rogue), Some(CertificateError::BadStatusResponse));
    // Delegated responder with OCSPSigning: accepted.
    let rk = p256();
    let responder = issue(
        "responder",
        &rk,
        Some((&pki.int, &pki.int_key)),
        &[
            ("basicConstraints", "CA:FALSE"),
            ("keyUsage", "critical,digitalSignature"),
            ("extendedKeyUsage", "OCSPSigning"),
        ],
        5,
    );
    let delegated = pki.ocsp(&pki.leaf, (&responder, &rk), CertStatus::Good, n - 60, next);
    assert_eq!(check(&delegated).unwrap(), RevocationStatus::Good);
    // Unsuccessful response.
    let try_later = OcspResponse::from_der(vec![0x30, 0x03, 0x0A, 0x01, 0x03]).unwrap();
    assert_eq!(bad(&try_later), Some(CertificateError::BadStatusResponse));
}

#[test]
fn certificate_public_key_verifies_the_holders_signature() {
    use opentls::{KeyPair, SecurityProfile, Signer, Verifier};
    let pki = Pki::new();
    let root = Pki::cert(&pki.root);
    let der = pki.root_key.to_der().unwrap();
    let holder = KeyPair::from_pkcs8_der(der.expose_secret()).unwrap();
    assert_eq!(root.public_key().unwrap(), holder.public_key());
    let signature = holder.sign(b"statement").unwrap();
    root.public_key()
        .unwrap()
        .verify(b"statement", &signature)
        .unwrap();
    root.verify(b"statement", &signature).unwrap();
    assert!(root.verify(b"other", &signature).is_err());
    let stranger = KeyPair::generate(SecurityProfile::Standard).unwrap();
    let forged = stranger.sign(b"statement").unwrap();
    assert!(root.verify(b"statement", &forged).is_err());
    assert!(
        Pki::cert(&pki.int)
            .verify(b"statement", &signature)
            .is_err()
    );
}
