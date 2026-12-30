//! Experimental composite ML-DSA (RFC 10073) signature schemes in TLS 1.3
//! (draft-ietf-tls-composite-mldsa-01, code points not assigned yet,
//! decisions.md §1.35): in-memory handshakes with server and client
//! authentication for several variants, refusal when the schemes are not
//! configured, refusal in TLS 1.2, PKCS#1 v1.5 composites refused in
//! `CertificateVerify`.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

mod common;

use common::{Ca, Kind, pump};
use crypto_core::pqc::CompositeMlDsaParams as P;
use std::sync::Arc;
use tls_proto::Error;
use tls_proto::alert::AlertDescription;
use tls_proto::client::ClientConnection;
use tls_proto::config::{ClientConfig, ServerConfig};
use tls_proto::server::ServerConnection;
use tls_proto::sign::{LocalSigningKey, SingleCert};
use tls_proto::sigs::{COMPOSITE_SCHEMES, SignatureScheme};
use tls_proto::suites::ProtocolVersion;
use tls_proto::verify::WebPkiVerifier;

const HOST: &str = "serveur.example";

/// Default schemes plus every experimental composite scheme.
fn with_composites() -> Vec<SignatureScheme> {
    let mut v = SignatureScheme::DEFAULT.to_vec();
    v.extend(COMPOSITE_SCHEMES);
    v
}

fn connect(
    client: ClientConfig,
    server: ServerConfig,
) -> (
    ClientConnection,
    ServerConnection,
    Result<(), Error>,
    Result<(), Error>,
) {
    let mut c = ClientConnection::new(Arc::new(client), HOST).unwrap();
    let mut s = ServerConnection::new(Arc::new(server));
    let (rc, rs) = pump(&mut c, &mut s);
    (c, s, rc, rs)
}

/// Server certificate with a composite key `p`, client offering the
/// composites.
fn configs(ca: &Ca, p: P) -> (ClientConfig, ServerConfig) {
    let cert = ca.certified(Kind::Composite(p), &format!("DNS:{HOST}"), "serverAuth");
    let client = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())))
        .with_signature_schemes(&with_composites())
        .unwrap();
    (client, ServerConfig::new(Arc::new(SingleCert(cert))))
}

#[test]
fn code_points_are_the_drafts_and_round_trip() {
    let expected = [
        (P::MlDsa44EcdsaP256, 0x0A04),
        (P::MlDsa65EcdsaP256, 0x0A05),
        (P::MlDsa65EcdsaP384, 0x0A06),
        (P::MlDsa87EcdsaP384, 0x0A07),
        (P::MlDsa44Ed25519, 0x0A09),
        // The draft's 0x0A0A is a GREASE value (RFC 8701).
        (P::MlDsa65Ed25519, 0xFE07),
        (P::MlDsa87Ed448, 0x0A0B),
        (P::MlDsa44Rsa2048Pkcs15, 0x0A0C),
        (P::MlDsa65Rsa3072Pkcs15, 0x0A0D),
        (P::MlDsa65Rsa4096Pkcs15, 0x0A0E),
        (P::MlDsa44Rsa2048Pss, 0x0A0F),
        (P::MlDsa65Rsa3072Pss, 0x0A10),
        (P::MlDsa87Rsa3072Pss, 0x0A11),
        (P::MlDsa65Rsa4096Pss, 0x0A12),
        (P::MlDsa87Rsa4096Pss, 0x0A13),
    ];
    for (p, v) in expected {
        let s = SignatureScheme::CompositeMlDsa(p);
        assert_eq!(s.to_u16(), v, "{p:?}");
        assert_eq!(SignatureScheme::from_u16(v), Some(s));
        assert!(!s.allowed_in_tls12());
        assert_eq!(s.digest(), None);
    }
    // 0x0A08 (P-521), neighbours, and the private-use values used before
    // the draft had any: unknown.
    for v in [0x0A03, 0x0A08, 0x0A14, 0xFE01, 0xFE10] {
        assert_eq!(SignatureScheme::from_u16(v), None);
    }
    // No GREASE signature algorithm value is a scheme (RFC 8701 §3.2),
    // 0x0A0A of the draft included.
    for i in 0..16u16 {
        assert_eq!(SignatureScheme::from_u16(0x0A0A + 0x1010 * i), None);
    }
    // Never in the default list.
    assert!(SignatureScheme::DEFAULT.iter().all(|s| !s.is_composite()));
    // PKCS#1 v1.5 composites: signature_algorithms_cert only.
    assert!(
        !SignatureScheme::CompositeMlDsa(P::MlDsa44Rsa2048Pkcs15).allowed_in_certificate_verify()
    );
    assert!(
        COMPOSITE_SCHEMES
            .iter()
            .all(|s| s.allowed_in_certificate_verify())
    );
}

#[test]
fn server_authentication_several_variants() {
    let ca = Ca::new("Test CA");
    for p in [
        P::MlDsa44Ed25519,
        P::MlDsa44EcdsaP256,
        P::MlDsa65EcdsaP384,
        P::MlDsa87EcdsaP384,
        P::MlDsa87Ed448,
        P::MlDsa65Ed25519,
    ] {
        let (cc, sc) = configs(&ca, p);
        let (c, s, rc, rs) = connect(cc, sc);
        rc.unwrap();
        rs.unwrap();
        let want = Some(SignatureScheme::CompositeMlDsa(p));
        assert_eq!(c.peer_signature_scheme(), want, "{p:?}");
        assert_eq!(s.local_signature_scheme(), want, "{p:?}");
        assert_eq!(c.protocol_version(), Some(ProtocolVersion::Tls13));
    }
}

#[test]
fn server_authentication_rsa_pss_composite() {
    let ca = Ca::new("Test CA");
    let (cc, sc) = configs(&ca, P::MlDsa44Rsa2048Pss);
    let (c, _s, rc, rs) = connect(cc, sc);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(
        c.peer_signature_scheme(),
        Some(SignatureScheme::CompositeMlDsa(P::MlDsa44Rsa2048Pss))
    );
}

#[test]
fn client_authentication_composite() {
    let ca = Ca::new("Test CA");
    for p in [P::MlDsa65EcdsaP256, P::MlDsa44Ed25519] {
        let server_cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
        let client_cert = ca.certified(Kind::Composite(p), "DNS:client.example", "clientAuth");
        let cc = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())))
            .with_client_auth(client_cert);
        let sc = ServerConfig::new(Arc::new(SingleCert(server_cert)))
            .with_client_auth(Arc::new(WebPkiVerifier::new(ca.store())))
            .with_client_signature_schemes(&with_composites())
            .unwrap();
        let (c, s, rc, rs) = connect(cc, sc);
        rc.unwrap();
        rs.unwrap();
        let want = Some(SignatureScheme::CompositeMlDsa(p));
        assert_eq!(s.peer_signature_scheme(), want);
        assert_eq!(c.local_signature_scheme(), want);
    }
}

#[test]
fn client_authentication_refused_when_server_did_not_request_composites() {
    let ca = Ca::new("Test CA");
    let server_cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let client_cert = ca.certified(Kind::Composite(P::MlDsa44Ed25519), "DNS:c", "clientAuth");
    let cc =
        ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store()))).with_client_auth(client_cert);
    // Default client schemes: no composite requested, the client has no
    // suitable certificate and sends none.
    let sc = ServerConfig::new(Arc::new(SingleCert(server_cert)))
        .with_client_auth(Arc::new(WebPkiVerifier::new(ca.store())));
    let (_c, _s, _rc, rs) = connect(cc, sc);
    assert_eq!(
        rs.unwrap_err().alert(),
        Some(AlertDescription::CertificateRequired)
    );
}

#[test]
fn refused_when_not_enabled() {
    let ca = Ca::new("Test CA");
    let (_, sc) = configs(&ca, P::MlDsa44Ed25519);
    // Default client: composites not offered, the server has no common
    // scheme.
    let cc = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())));
    let (_c, _s, rc, rs) = connect(cc, sc);
    assert_eq!(
        rs.unwrap_err().alert(),
        Some(AlertDescription::HandshakeFailure)
    );
    assert!(rc.is_err());
}

#[test]
fn refused_in_tls12() {
    let ca = Ca::new("Test CA");
    let (cc, sc) = configs(&ca, P::MlDsa44EcdsaP256);
    let cc = cc
        .with_protocol_versions(&[ProtocolVersion::Tls12])
        .unwrap();
    let sc = sc
        .with_protocol_versions(&[ProtocolVersion::Tls13, ProtocolVersion::Tls12])
        .unwrap();
    let (_c, _s, rc, rs) = connect(cc, sc);
    // The TLS 1.2 server has no scheme allowed in TLS 1.2 for its key.
    assert!(rs.is_err());
    assert!(rc.is_err());
}

#[test]
fn pkcs15_composites_refused_in_configuration_and_keys() {
    let ca = Ca::new("Test CA");
    let pkcs = SignatureScheme::CompositeMlDsa(P::MlDsa44Rsa2048Pkcs15);
    let cc = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())));
    assert!(matches!(
        cc.with_signature_schemes(&[pkcs]),
        Err(Error::InvalidConfig(_))
    ));
    let sc = ServerConfig::new(Arc::new(SingleCert(ca.certified(
        Kind::P256,
        "DNS:x",
        "serverAuth",
    ))));
    assert!(matches!(
        sc.with_client_signature_schemes(&[pkcs]),
        Err(Error::InvalidConfig(_))
    ));
    // A PKCS#1 v1.5 composite key cannot sign a CertificateVerify.
    let key = common::key(Kind::Composite(P::MlDsa44Rsa2048Pkcs15));
    assert!(LocalSigningKey::new(key).is_err());
}

#[test]
fn composite_signature_from_wrong_variant_refused() {
    // A signature made with one variant never verifies under another
    // variant's scheme (the scheme is bound to the key).
    let ca = Ca::new("Test CA");
    let (cert, key) = ca.issue(
        Kind::Composite(P::MlDsa44Ed25519),
        "DNS:x",
        "serverAuth",
        (-60, 3600),
    );
    let msg = b"content";
    let s = SignatureScheme::CompositeMlDsa(P::MlDsa44Ed25519);
    let sig = key.sign(&s.algorithm(), msg).unwrap();
    tls_proto::sigs::verify_with_certificate(cert.der(), s, msg, &sig).unwrap();
    let other = SignatureScheme::CompositeMlDsa(P::MlDsa65Ed25519);
    assert_eq!(
        tls_proto::sigs::verify_with_certificate(cert.der(), other, msg, &sig)
            .unwrap_err()
            .alert(),
        Some(AlertDescription::IllegalParameter)
    );
    let mut bad = sig.clone();
    bad[10] ^= 1;
    assert_eq!(
        tls_proto::sigs::verify_with_certificate(cert.der(), s, msg, &bad)
            .unwrap_err()
            .alert(),
        Some(AlertDescription::DecryptError)
    );
    // Never in TLS 1.2.
    assert!(tls_proto::sigs::verify_with_certificate_tls12(cert.der(), s, msg, &sig).is_err());
}
