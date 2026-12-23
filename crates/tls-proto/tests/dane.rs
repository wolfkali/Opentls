//! DANE (RFC 6698, RFC 7671) on the client's verification of the server, in
//! memory: DANE-EE(3) without chain, dates or (optionally) name, DANE-TA(2)
//! without trust store, PKIX-TA(0) / PKIX-EE(1) on top of PKIX, refusals
//! (`CertificateError::DaneMismatch`), and raw public keys matched by a
//! DANE-EE(3) SPKI(1) record.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

mod common;

use common::{Ca, Kind, key, pump};
use crypto_core::digest::{DigestAlgorithm, hash};
use pki_x509::X509;
use pki_x509::dane::Dane;
use pki_x509::verify::TrustStore;
use std::sync::Arc;
use tls_proto::alert::AlertDescription;
use tls_proto::client::ClientConnection;
use tls_proto::config::{ClientConfig, ServerConfig};
use tls_proto::rpk::CertificateType;
use tls_proto::server::ServerConnection;
use tls_proto::sign::{CertifiedKey, LocalSigningKey, SingleCert};
use tls_proto::verify::WebPkiVerifier;
use tls_proto::{CertificateError, Error};

const HOST: &str = "serveur.example";

/// Association data: selector 0 (certificate) / 1 (SPKI), matching type 0
/// (full) / 1 (SHA-256) / 2 (SHA-512).
fn tlsa(x: &X509, selector: u8, mtype: u8) -> Vec<u8> {
    let c = x.cert().unwrap();
    let input = if selector == 0 { x.der() } else { c.spki };
    raw(input, mtype)
}

fn raw(input: &[u8], mtype: u8) -> Vec<u8> {
    let alg = match mtype {
        0 => return input.to_vec(),
        1 => DigestAlgorithm::Sha256,
        _ => DigestAlgorithm::Sha512,
    };
    let mut out = vec![0; alg.output_len()];
    hash(alg, input, &mut out).unwrap();
    out
}

fn set(records: &[(u8, u8, u8, Vec<u8>)], ee_names: bool) -> Dane {
    let mut d = Dane::new();
    d.set_ee_name_checks(ee_names);
    for (u, s, m, data) in records {
        d.add(*u, *s, *m, data).unwrap();
    }
    d
}

/// Server presenting `chain` (end entity first) with `k`.
fn server(chain: &[&X509], k: &Arc<LocalSigningKey>) -> ServerConfig {
    let ck = CertifiedKey::new(
        chain.iter().map(|x| x.der().to_vec()).collect(),
        Arc::clone(k) as _,
    )
    .unwrap();
    ServerConfig::new(Arc::new(SingleCert(Arc::new(ck))))
}

fn run(verifier: WebPkiVerifier, sc: ServerConfig, host: &str) -> Result<(), Error> {
    let cc = ClientConfig::new(Arc::new(verifier));
    let mut c = ClientConnection::new(Arc::new(cc), host).unwrap();
    let mut s = ServerConnection::new(Arc::new(sc));
    pump(&mut c, &mut s).0
}

fn dane_error(r: Result<(), Error>) -> Option<CertificateError> {
    r.unwrap_err().certificate_error()
}

#[test]
fn dane_ee_needs_no_chain_dates_or_name() {
    let ca = Ca::new("Hidden CA");
    // Expired, issued by an unknown CA, for another name.
    let (x, k) = ca.issue(
        Kind::P256,
        "DNS:other.example",
        "serverAuth",
        (-7200, -3600),
    );
    let k = Arc::new(LocalSigningKey::new(k).unwrap());
    for sel in 0..2 {
        for mt in 0..3 {
            let v = WebPkiVerifier::new(TrustStore::new())
                .with_dane(set(&[(3, sel, mt, tlsa(&x, sel, mt))], false));
            run(v, server(&[&x], &k), HOST).unwrap();
        }
    }
    // OpenSSL's default keeps the name check.
    let v =
        WebPkiVerifier::new(TrustStore::new()).with_dane(set(&[(3, 1, 1, tlsa(&x, 1, 1))], true));
    let r = run(v, server(&[&x], &k), HOST);
    assert_eq!(dane_error(r), Some(CertificateError::NameMismatch));
    // No matching record: refused, `bad_certificate`.
    let (y, _) = ca.issue(Kind::P256, "DNS:serveur.example", "serverAuth", (-60, 3600));
    let v =
        WebPkiVerifier::new(TrustStore::new()).with_dane(set(&[(3, 1, 1, tlsa(&y, 1, 1))], false));
    let e = run(v, server(&[&x], &k), HOST).unwrap_err();
    assert_eq!(e.alert(), Some(AlertDescription::BadCertificate));
    assert_eq!(e.certificate_error(), Some(CertificateError::DaneMismatch));
}

#[test]
fn dane_ta_anchors_without_the_store() {
    let ca = Ca::new("Private CA");
    let (x, k) = ca.issue(
        Kind::P256,
        &format!("DNS:{HOST}"),
        "serverAuth",
        (-60, 3600),
    );
    let k = Arc::new(LocalSigningKey::new(k).unwrap());
    for sel in 0..2 {
        for mt in 0..3 {
            let v = WebPkiVerifier::new(TrustStore::new())
                .with_dane(set(&[(2, sel, mt, tlsa(&ca.cert, sel, mt))], false));
            run(v, server(&[&x, &ca.cert], &k), HOST).unwrap();
        }
    }
    // `2 1 0`: bare anchor key, the CA certificate is not even sent.
    let v = WebPkiVerifier::new(TrustStore::new())
        .with_dane(set(&[(2, 1, 0, tlsa(&ca.cert, 1, 0))], false));
    run(v, server(&[&x], &k), HOST).unwrap();
    // The name is still checked.
    let v = WebPkiVerifier::new(TrustStore::new())
        .with_dane(set(&[(2, 0, 1, tlsa(&ca.cert, 0, 1))], false));
    let r = run(v, server(&[&x, &ca.cert], &k), "autre.example");
    assert_eq!(dane_error(r), Some(CertificateError::NameMismatch));
    // Another anchor: no match, even with the CA in the store.
    let other = Ca::new("Other CA");
    let v = WebPkiVerifier::new(ca.store())
        .with_dane(set(&[(2, 0, 1, tlsa(&other.cert, 0, 1))], false));
    let r = run(v, server(&[&x, &ca.cert], &k), HOST);
    assert_eq!(dane_error(r), Some(CertificateError::DaneMismatch));
}

#[test]
fn pkix_usages_add_a_constraint() {
    let ca = Ca::new("Public CA");
    let (x, k) = ca.issue(
        Kind::P256,
        &format!("DNS:{HOST}"),
        "serverAuth",
        (-60, 3600),
    );
    let k = Arc::new(LocalSigningKey::new(k).unwrap());
    let (y, _) = ca.issue(
        Kind::P256,
        &format!("DNS:{HOST}"),
        "serverAuth",
        (-60, 3600),
    );
    let other = Ca::new("Other CA");
    let ok = [
        (0, 0, 1, tlsa(&ca.cert, 0, 1)),
        (0, 1, 2, tlsa(&ca.cert, 1, 2)),
        (1, 0, 0, tlsa(&x, 0, 0)),
        (1, 1, 1, tlsa(&x, 1, 1)),
    ];
    for r in ok {
        let v = WebPkiVerifier::new(ca.store()).with_dane(set(&[r], false));
        run(v, server(&[&x], &k), HOST).unwrap();
    }
    // PKIX still applies: unknown CA.
    let v =
        WebPkiVerifier::new(TrustStore::new()).with_dane(set(&[(1, 1, 1, tlsa(&x, 1, 1))], false));
    let r = run(v, server(&[&x], &k), HOST);
    assert_eq!(dane_error(r), Some(CertificateError::UnknownIssuer));
    // Valid PKIX path, but no matching record.
    for r in [
        (1, 1, 1, tlsa(&y, 1, 1)),
        (0, 0, 1, tlsa(&other.cert, 0, 1)),
    ] {
        let v = WebPkiVerifier::new(ca.store()).with_dane(set(&[r], false));
        let r = run(v, server(&[&x], &k), HOST);
        assert_eq!(dane_error(r), Some(CertificateError::DaneMismatch));
    }
    // An empty set is no DANE.
    let v = WebPkiVerifier::new(ca.store()).with_dane(Dane::new());
    run(v, server(&[&x], &k), HOST).unwrap();
}

#[test]
fn raw_public_key_matched_by_dane_ee() {
    let k = key(Kind::Ed25519);
    let ck = CertifiedKey::raw_public_key(Arc::new(LocalSigningKey::new(k).unwrap())).unwrap();
    let spki = ck.spki().to_vec();
    let sc = ServerConfig::new(Arc::new(SingleCert(Arc::new(ck))))
        .with_server_certificate_types(&[CertificateType::RawPublicKey])
        .unwrap();
    let connect = |d: Dane| {
        let v = WebPkiVerifier::new(TrustStore::new()).with_dane(d);
        let cc = ClientConfig::new(Arc::new(v))
            .with_server_certificate_types(&[CertificateType::RawPublicKey])
            .unwrap();
        let mut c = ClientConnection::new(Arc::new(cc), HOST).unwrap();
        let mut s = ServerConnection::new(Arc::new(sc.clone()));
        pump(&mut c, &mut s).0
    };
    for mt in 0..3 {
        connect(set(&[(3, 1, mt, raw(&spki, mt))], false)).unwrap();
    }
    let other =
        CertifiedKey::raw_public_key(Arc::new(LocalSigningKey::new(key(Kind::Ed25519)).unwrap()))
            .unwrap();
    let r = connect(set(&[(3, 1, 1, raw(other.spki(), 1))], false));
    assert_eq!(dane_error(r), Some(CertificateError::UntrustedRawPublicKey));
}
