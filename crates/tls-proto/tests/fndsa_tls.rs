//! Experimental FN-DSA signature schemes in TLS 1.3 (provisional private-use
//! code points `0xFE20` / `0xFE21`, decisions.md §1.36, not interoperable):
//! in-memory handshakes with FN-DSA server and client certificates (FN-DSA
//! and classical CAs), refusal when the schemes or the chain opt-in are
//! missing, refusal in TLS 1.2.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

mod common;

use common::{Ca, Kind, pump};
use crypto_core::pqc::FnDsaParams as P;
use std::sync::Arc;
use tls_proto::Error;
use tls_proto::alert::AlertDescription;
use tls_proto::client::ClientConnection;
use tls_proto::config::{ClientConfig, ServerConfig};
use tls_proto::server::ServerConnection;
use tls_proto::sign::SingleCert;
use tls_proto::sigs::{FN_DSA_SCHEMES, SignatureScheme};
use tls_proto::suites::ProtocolVersion;
use tls_proto::verify::WebPkiVerifier;

const HOST: &str = "serveur.example";

fn with_fn_dsa() -> Vec<SignatureScheme> {
    let mut v = SignatureScheme::DEFAULT.to_vec();
    v.extend(FN_DSA_SCHEMES);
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

#[test]
fn code_points_are_private_use_and_round_trip() {
    for (p, v) in [(P::FnDsa512, 0xFE20), (P::FnDsa1024, 0xFE21)] {
        let s = SignatureScheme::FnDsa(p);
        assert_eq!(s.to_u16(), v);
        assert_eq!(SignatureScheme::from_u16(v), Some(s));
        assert!(s.is_fn_dsa());
        assert!(!s.allowed_in_tls12());
        assert!(s.allowed_in_certificate_verify());
        assert_eq!(s.digest(), None);
    }
    assert!(SignatureScheme::DEFAULT.iter().all(|s| !s.is_fn_dsa()));
    assert_eq!(SignatureScheme::from_u16(0xFE22), None);
}

#[test]
fn server_authentication_fn_dsa_ca_and_leaf() {
    let ca = Ca::new_with("FN-DSA CA", Kind::FnDsa(P::FnDsa1024));
    for p in [P::FnDsa512, P::FnDsa1024] {
        let cert = ca.certified(Kind::FnDsa(p), &format!("DNS:{HOST}"), "serverAuth");
        let cc = ClientConfig::new(Arc::new(
            WebPkiVerifier::new(ca.store()).experimental_fn_dsa(),
        ))
        .with_signature_schemes(&with_fn_dsa())
        .unwrap();
        let sc = ServerConfig::new(Arc::new(SingleCert(cert)));
        let (c, s, rc, rs) = connect(cc, sc);
        rc.unwrap();
        rs.unwrap();
        let want = Some(SignatureScheme::FnDsa(p));
        assert_eq!(c.peer_signature_scheme(), want);
        assert_eq!(s.local_signature_scheme(), want);
        assert_eq!(c.protocol_version(), Some(ProtocolVersion::Tls13));
    }
}

#[test]
fn client_authentication_fn_dsa() {
    let ca = Ca::new("Test CA");
    let server_cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let client_cert = ca.certified(Kind::FnDsa(P::FnDsa512), "DNS:client.example", "clientAuth");
    let cc =
        ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store()))).with_client_auth(client_cert);
    let sc = ServerConfig::new(Arc::new(SingleCert(server_cert)))
        .with_client_auth(Arc::new(
            WebPkiVerifier::new(ca.store()).experimental_fn_dsa(),
        ))
        .with_client_signature_schemes(&with_fn_dsa())
        .unwrap();
    let (c, s, rc, rs) = connect(cc, sc);
    rc.unwrap();
    rs.unwrap();
    let want = Some(SignatureScheme::FnDsa(P::FnDsa512));
    assert_eq!(s.peer_signature_scheme(), want);
    assert_eq!(c.local_signature_scheme(), want);
}

#[test]
fn refused_when_schemes_not_configured() {
    let ca = Ca::new("Test CA");
    let cert = ca.certified(
        Kind::FnDsa(P::FnDsa512),
        &format!("DNS:{HOST}"),
        "serverAuth",
    );
    let cc = ClientConfig::new(Arc::new(
        WebPkiVerifier::new(ca.store()).experimental_fn_dsa(),
    ));
    let sc = ServerConfig::new(Arc::new(SingleCert(cert)));
    let (_c, _s, rc, rs) = connect(cc, sc);
    assert_eq!(
        rs.unwrap_err().alert(),
        Some(AlertDescription::HandshakeFailure)
    );
    assert!(rc.is_err());
}

#[test]
fn refused_without_chain_opt_in() {
    let ca = Ca::new("Test CA");
    let cert = ca.certified(
        Kind::FnDsa(P::FnDsa512),
        &format!("DNS:{HOST}"),
        "serverAuth",
    );
    // Schemes offered, but the verifier does not accept FN-DSA keys.
    let cc = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())))
        .with_signature_schemes(&with_fn_dsa())
        .unwrap();
    let sc = ServerConfig::new(Arc::new(SingleCert(cert)));
    let (_c, _s, rc, _rs) = connect(cc, sc);
    assert_eq!(
        rc.unwrap_err().alert(),
        Some(AlertDescription::BadCertificate)
    );
}

#[test]
fn refused_in_tls12() {
    let ca = Ca::new("Test CA");
    let cert = ca.certified(
        Kind::FnDsa(P::FnDsa512),
        &format!("DNS:{HOST}"),
        "serverAuth",
    );
    let cc = ClientConfig::new(Arc::new(
        WebPkiVerifier::new(ca.store()).experimental_fn_dsa(),
    ))
    .with_signature_schemes(&with_fn_dsa())
    .unwrap()
    .with_protocol_versions(&[ProtocolVersion::Tls12])
    .unwrap();
    let sc = ServerConfig::new(Arc::new(SingleCert(cert)))
        .with_protocol_versions(&[ProtocolVersion::Tls13, ProtocolVersion::Tls12])
        .unwrap();
    let (_c, _s, rc, rs) = connect(cc, sc);
    assert!(rc.is_err() || rs.is_err());
}
