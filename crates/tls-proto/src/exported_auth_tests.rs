//! Exported Authenticators (RFC 9261): in-memory TLS 1.3 connections, both
//! directions, refusals and forged authenticators (built inside the crate
//! with the wrong role labels).

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::expect_used
)]

use super::*;
use crate::client::ClientConnection;
use crate::config::{ClientConfig, ServerConfig};
use crate::server::ServerConnection;
use crate::sign::SingleCert;
use crate::test_common::{Ca, Kind, pump};
use crate::verify::{ClientCertVerifier, ServerCertVerifier, WebPkiVerifier};
use std::sync::Arc;

const HOST: &str = "serveur.example";

fn connect_with(ca: &Ca, versions: &[ProtocolVersion]) -> (ClientConnection, ServerConnection) {
    let cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let cc = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())))
        .with_protocol_versions(versions)
        .unwrap();
    let sc = ServerConfig::new(Arc::new(SingleCert(cert)))
        .with_protocol_versions(versions)
        .unwrap();
    let mut c = ClientConnection::new(Arc::new(cc), HOST).unwrap();
    let mut s = ServerConnection::new(Arc::new(sc));
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    (c, s)
}

fn connect(ca: &Ca) -> (ClientConnection, ServerConnection) {
    connect_with(ca, &[ProtocolVersion::Tls13])
}

fn chain_of(v: ValidatedAuthenticator) -> Vec<Vec<u8>> {
    match v {
        ValidatedAuthenticator::Certificate { chain, .. } => chain,
        ValidatedAuthenticator::Empty { .. } => panic!("empty authenticator"),
    }
}

#[test]
fn server_requests_client_authenticator() {
    let ca = Ca::new("EA CA");
    let (mut c, mut s) = connect(&ca);
    let client_cert = ca.certified(Kind::Ed25519, "DNS:client.example", "clientAuth");
    let req = s.exported_authenticator_request(&[]).unwrap();
    assert_eq!(req[0], 13);
    let parsed = AuthenticatorRequest::parse(&req).unwrap();
    assert!(!parsed.is_from_client());
    assert_eq!(parsed.context().len(), 32);
    let auth = c.exported_authenticator(&req, Some(&client_cert)).unwrap();
    assert_eq!(
        authenticator_context(&auth).unwrap().as_deref(),
        Some(parsed.context())
    );
    let v = s.validate_exported_authenticator(&req, &auth).unwrap();
    let ValidatedAuthenticator::Certificate {
        context,
        chain,
        scheme,
        ..
    } = v
    else {
        panic!("empty");
    };
    assert_eq!(context, parsed.context());
    assert_eq!(scheme, SignatureScheme::Ed25519);
    assert_eq!(chain, client_cert.chain());
    // The application verifies the chain with its own verifier.
    let verifier = WebPkiVerifier::new(ca.store());
    assert!(verifier.verify_client_cert(&chain[0], &[]).is_ok());
    // Validated once only; the client answers a request once only.
    assert!(s.validate_exported_authenticator(&req, &auth).is_err());
    assert!(c.exported_authenticator(&req, Some(&client_cert)).is_err());
}

#[test]
fn client_requests_server_authenticator_for_another_name() {
    let ca = Ca::new("EA CA");
    let (mut c, mut s) = connect(&ca);
    let other = ca.certified(Kind::P384, "DNS:autre.example", "serverAuth");
    let req = c
        .exported_authenticator_request(Some("autre.example"))
        .unwrap();
    assert_eq!(req[0], 17);
    let parsed = AuthenticatorRequest::parse(&req).unwrap();
    assert!(parsed.is_from_client());
    assert_eq!(parsed.server_name(), Some("autre.example"));
    let auth = s.exported_authenticator(Some(&req), Some(&other)).unwrap();
    let chain = chain_of(
        c.validate_exported_authenticator(Some(&req), &auth)
            .unwrap(),
    );
    let verifier = WebPkiVerifier::new(ca.store());
    assert!(
        verifier
            .verify_server_cert(&chain[0], &[], "autre.example", None)
            .is_ok()
    );
    assert!(
        verifier
            .verify_server_cert(&chain[0], &[], HOST, None)
            .is_err()
    );
    assert!(
        c.exported_authenticator_request(Some("not a name"))
            .is_err()
    );
}

#[test]
fn empty_authenticators() {
    let ca = Ca::new("EA CA");
    let (mut c, mut s) = connect(&ca);
    // No certificate: refusal.
    let req = s.exported_authenticator_request(&[]).unwrap();
    let auth = c.exported_authenticator(&req, None).unwrap();
    assert_eq!(auth[0], FINISHED);
    assert_eq!(authenticator_context(&auth).unwrap(), None);
    let v = s.validate_exported_authenticator(&req, &auth).unwrap();
    assert!(matches!(v, ValidatedAuthenticator::Empty { .. }));
    // Certificate whose key matches no requested scheme: refusal too.
    let req = c.exported_authenticator_request(None).unwrap();
    let mut r = AuthenticatorRequest::parse(&req).unwrap();
    r.schemes = vec![SignatureScheme::Ed448];
    let cert = ca.certified(Kind::P256, "DNS:x.example", "serverAuth");
    let auth =
        create_authenticator(&mut s.info, false, Some((&req, &r)), Some(&cert), false).unwrap();
    assert_eq!(auth[0], FINISHED);
    assert!(matches!(
        c.validate_exported_authenticator(Some(&req), &auth)
            .unwrap(),
        ValidatedAuthenticator::Empty { .. }
    ));
    // Tampered empty authenticator.
    let req = s.exported_authenticator_request(&[]).unwrap();
    let mut auth = c.exported_authenticator(&req, None).unwrap();
    *auth.last_mut().unwrap() ^= 1;
    assert!(s.validate_exported_authenticator(&req, &auth).is_err());
}

#[test]
fn spontaneous_server_authenticator() {
    let ca = Ca::new("EA CA");
    let (mut c, mut s) = connect(&ca);
    let cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let auth = s.exported_authenticator(None, Some(&cert)).unwrap();
    let ctx = authenticator_context(&auth).unwrap().unwrap();
    assert_eq!(ctx.len(), 32);
    let v = c.validate_exported_authenticator(None, &auth).unwrap();
    assert!(matches!(&v, ValidatedAuthenticator::Certificate { context, .. } if *context == ctx));
    // Replay refused (context already used).
    assert!(c.validate_exported_authenticator(None, &auth).is_err());
    // No spontaneous refusal, nor without a certificate.
    assert!(s.exported_authenticator(None, None).is_err());
    let req = s.exported_authenticator_request(&[]).unwrap();
    let empty = c.exported_authenticator(&req, None).unwrap();
    assert!(c.validate_exported_authenticator(None, &empty).is_err());
}

#[test]
fn wrong_context_and_foreign_requests() {
    let ca = Ca::new("EA CA");
    let (mut c, mut s) = connect(&ca);
    let cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let a = c.exported_authenticator_request(None).unwrap();
    let b = c.exported_authenticator_request(None).unwrap();
    let auth_a = s.exported_authenticator(Some(&a), Some(&cert)).unwrap();
    // Authenticator for A presented for B.
    let e = c
        .validate_exported_authenticator(Some(&b), &auth_a)
        .unwrap_err();
    assert!(e.to_string().contains("context"), "{e}");
    // Request not issued by this client (forged with a fresh context).
    let mut forged = a.clone();
    forged[5] ^= 1;
    assert!(
        c.validate_exported_authenticator(Some(&forged), &auth_a)
            .is_err()
    );
    // A request sent in the wrong direction is not answered.
    assert!(c.exported_authenticator(&a, Some(&cert)).is_err());
    let sreq = s.exported_authenticator_request(&[]).unwrap();
    assert!(s.exported_authenticator(Some(&sreq), Some(&cert)).is_err());
    // A peer request reusing one of our contexts is refused.
    let mut echo = Vec::new();
    let mut e = Extensions::new();
    push_schemes(&mut e, &[SignatureScheme::EcdsaP256Sha256]).unwrap();
    let ctx = AuthenticatorRequest::parse(&sreq).unwrap().context;
    echo.extend(encode_request(CLIENT_CERTIFICATE_REQUEST, &ctx, &e).unwrap());
    assert!(s.exported_authenticator(Some(&echo), Some(&cert)).is_err());
    // Still valid for A.
    assert!(c.validate_exported_authenticator(Some(&a), &auth_a).is_ok());
}

#[test]
fn tampered_authenticators() {
    let ca = Ca::new("EA CA");
    let (mut c, mut s) = connect(&ca);
    let client_cert = ca.certified(Kind::P256, "DNS:client.example", "clientAuth");
    let req = s.exported_authenticator_request(&[]).unwrap();
    let auth = c.exported_authenticator(&req, Some(&client_cert)).unwrap();
    let msgs = messages(&auth).unwrap();
    let cert_len = msgs[0].1.len();
    let cv_len = msgs[1].1.len();
    // Finished.
    let mut t = auth.clone();
    *t.last_mut().unwrap() ^= 0x80;
    let e = s.validate_exported_authenticator(&req, &t).unwrap_err();
    assert!(e.to_string().contains("Finished"), "{e}");
    // CertificateVerify signature.
    let mut t = auth.clone();
    t[cert_len + cv_len - 3] ^= 1;
    assert!(s.validate_exported_authenticator(&req, &t).is_err());
    // Truncated, trailing data, Finished alone in place of a certificate.
    assert!(
        s.validate_exported_authenticator(&req, &auth[..auth.len() - 1])
            .is_err()
    );
    let mut t = auth.clone();
    t.extend_from_slice(&auth[cert_len + cv_len..]);
    assert!(s.validate_exported_authenticator(&req, &t).is_err());
    // Still valid untouched.
    assert!(s.validate_exported_authenticator(&req, &auth).is_ok());
}

#[test]
fn wrong_role_labels_are_refused() {
    let ca = Ca::new("EA CA");
    let (mut c, mut s) = connect(&ca);
    let cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let req = c.exported_authenticator_request(None).unwrap();
    let mut r = AuthenticatorRequest::parse(&req).unwrap();
    // The server builds its answer with the *client* labels.
    r.from_client = false;
    let auth =
        create_authenticator(&mut s.info, true, Some((&req, &r)), Some(&cert), false).unwrap();
    assert!(
        c.validate_exported_authenticator(Some(&req), &auth)
            .is_err()
    );
    // Same for an empty authenticator (Finished key of the wrong role).
    let req = c.exported_authenticator_request(None).unwrap();
    let mut r = AuthenticatorRequest::parse(&req).unwrap();
    r.from_client = false;
    let auth = create_authenticator(&mut s.info, true, Some((&req, &r)), None, false).unwrap();
    assert!(
        c.validate_exported_authenticator(Some(&req), &auth)
            .is_err()
    );
}

#[test]
fn authenticator_is_bound_to_the_connection() {
    let ca = Ca::new("EA CA");
    let (mut c1, mut s1) = connect(&ca);
    let (_c2, mut s2) = connect(&ca);
    let cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let req = c1.exported_authenticator_request(None).unwrap();
    // Answered on another connection: other exporter, refused.
    let auth = s2.exported_authenticator(Some(&req), Some(&cert)).unwrap();
    assert!(
        c1.validate_exported_authenticator(Some(&req), &auth)
            .is_err()
    );
    let auth = s1.exported_authenticator(Some(&req), Some(&cert)).unwrap();
    assert!(
        c1.validate_exported_authenticator(Some(&req), &auth)
            .is_ok()
    );
}

#[test]
fn refused_outside_tls13() {
    let ca = Ca::new("EA CA");
    let (mut c, mut s) = connect_with(&ca, &[ProtocolVersion::Tls12]);
    assert!(matches!(
        c.exported_authenticator_request(None),
        Err(Error::InvalidConfig(_))
    ));
    assert!(matches!(
        s.exported_authenticator_request(&[]),
        Err(Error::InvalidConfig(_))
    ));
    let cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    assert!(s.exported_authenticator(None, Some(&cert)).is_err());
    // Before the handshake.
    let cc = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())));
    let mut c = ClientConnection::new(Arc::new(cc), HOST).unwrap();
    assert!(c.exported_authenticator_request(None).is_err());
}

#[test]
fn malformed_requests() {
    let mut e = Extensions::new();
    push_schemes(&mut e, &[SignatureScheme::Ed25519]).unwrap();
    // Empty context.
    let m = encode_request(CERTIFICATE_REQUEST, &[], &e).unwrap();
    assert!(AuthenticatorRequest::parse(&m).is_err());
    // Without signature_algorithms.
    let m = encode_request(CERTIFICATE_REQUEST, &[1; 8], &Extensions::new()).unwrap();
    assert!(AuthenticatorRequest::parse(&m).is_err());
    // Other message type, trailing byte.
    let mut m = encode_request(CERTIFICATE_REQUEST, &[1; 8], &e).unwrap();
    assert!(AuthenticatorRequest::parse(&m).is_ok());
    m[0] = 11;
    assert!(AuthenticatorRequest::parse(&m).is_err());
    m[0] = 13;
    m.push(0);
    assert!(AuthenticatorRequest::parse(&m).is_err());
    assert!(authenticator_context(&[]).is_err());
    assert!(authenticator_context(&[CERTIFICATE_VERIFY, 0, 0, 0]).is_err());
}
