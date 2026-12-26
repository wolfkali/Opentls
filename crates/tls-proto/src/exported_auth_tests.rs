//! Exported Authenticators (RFC 9261): in-memory TLS 1.3 and hardened
//! TLS 1.2 connections, both directions, refusals and forged
//! authenticators (built inside the crate with the wrong role labels).
//! DTLS: `tests/dtls_exported_auth.rs`.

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
fn fn_dsa_authenticators_only_when_requested() {
    // Experimental FN-DSA (provisional code points, decisions.md §1.36):
    // signed only when the request (or, for a spontaneous server
    // authenticator, the `ClientHello`) lists the scheme, which a
    // configuration does only explicitly.
    use crate::sigs::FN_DSA_SCHEMES;
    use crypto_core::pqc::FnDsaParams as P;
    let ca = Ca::new("EA CA");
    let mut schemes = SignatureScheme::DEFAULT.to_vec();
    schemes.extend(FN_DSA_SCHEMES);
    let server_cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let cc = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())))
        .with_signature_schemes(&schemes)
        .unwrap();
    let sc = ServerConfig::new(Arc::new(SingleCert(server_cert)))
        .with_client_signature_schemes(&schemes)
        .unwrap();
    let mut c = ClientConnection::new(Arc::new(cc), HOST).unwrap();
    let mut s = ServerConnection::new(Arc::new(sc));
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    let client_fn = ca.certified(Kind::FnDsa(P::FnDsa512), "DNS:client.example", "clientAuth");
    let server_fn = ca.certified(Kind::FnDsa(P::FnDsa1024), "DNS:autre.example", "serverAuth");
    // Server → client.
    let req = s.exported_authenticator_request(&[]).unwrap();
    let auth = c.exported_authenticator(&req, Some(&client_fn)).unwrap();
    let ValidatedAuthenticator::Certificate { chain, scheme, .. } =
        s.validate_exported_authenticator(&req, &auth).unwrap()
    else {
        panic!("empty");
    };
    assert_eq!(scheme, SignatureScheme::FnDsa(P::FnDsa512));
    // The returned chain needs the verifier's opt-in too.
    assert!(
        WebPkiVerifier::new(ca.store())
            .experimental_fn_dsa()
            .verify_client_cert(&chain[0], &[])
            .is_ok()
    );
    assert!(
        WebPkiVerifier::new(ca.store())
            .verify_client_cert(&chain[0], &[])
            .is_err()
    );
    // Client → server, and spontaneous.
    let req = c
        .exported_authenticator_request(Some("autre.example"))
        .unwrap();
    let auth = s
        .exported_authenticator(Some(&req), Some(&server_fn))
        .unwrap();
    assert!(matches!(
        c.validate_exported_authenticator(Some(&req), &auth)
            .unwrap(),
        ValidatedAuthenticator::Certificate {
            scheme: SignatureScheme::FnDsa(P::FnDsa1024),
            ..
        }
    ));
    let auth = s.exported_authenticator(None, Some(&server_fn)).unwrap();
    assert!(c.validate_exported_authenticator(None, &auth).is_ok());

    // Default configurations: FN-DSA never requested.
    let (mut c, mut s) = connect(&ca);
    let req = s.exported_authenticator_request(&[]).unwrap();
    let auth = c.exported_authenticator(&req, Some(&client_fn)).unwrap();
    assert_eq!(auth[0], FINISHED);
    assert!(matches!(
        s.validate_exported_authenticator(&req, &auth).unwrap(),
        ValidatedAuthenticator::Empty { .. }
    ));
    assert!(s.exported_authenticator(None, Some(&server_fn)).is_err());
    // Forged: FN-DSA signature against a request that did not list it.
    let req = s.exported_authenticator_request(&[]).unwrap();
    let mut r = AuthenticatorRequest::parse(&req).unwrap();
    r.schemes = FN_DSA_SCHEMES.to_vec();
    let auth =
        create_authenticator(&mut c.info, true, Some((&req, &r)), Some(&client_fn), false).unwrap();
    assert!(s.validate_exported_authenticator(&req, &auth).is_err());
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
fn hardened_tls12_both_directions() {
    let ca = Ca::new("EA CA");
    let (mut c, mut s) = connect_with(&ca, &[ProtocolVersion::Tls12]);
    assert_eq!(c.info.version, Some(ProtocolVersion::Tls12));
    // The hardened profile always negotiates the Extended Master Secret.
    assert!(matches!(
        c.info.exporter,
        Some(Exporter::Tls12 {
            extended_master_secret: true,
            ..
        })
    ));
    // Server → client request, client authenticator (TLS 1.3 structures
    // and TLS 1.3 schemes on a TLS 1.2 connection, RFC 9261 §4, §5.2.2).
    let client_cert = ca.certified(Kind::Ed25519, "DNS:client.example", "clientAuth");
    let req = s.exported_authenticator_request(&[]).unwrap();
    let auth = c.exported_authenticator(&req, Some(&client_cert)).unwrap();
    let chain = chain_of(s.validate_exported_authenticator(&req, &auth).unwrap());
    let verifier = WebPkiVerifier::new(ca.store());
    assert!(verifier.verify_client_cert(&chain[0], &[]).is_ok());
    assert!(s.validate_exported_authenticator(&req, &auth).is_err());
    // Client → server request for another name.
    let other = ca.certified(Kind::P384, "DNS:autre.example", "serverAuth");
    let req = c
        .exported_authenticator_request(Some("autre.example"))
        .unwrap();
    let auth = s.exported_authenticator(Some(&req), Some(&other)).unwrap();
    let v = c
        .validate_exported_authenticator(Some(&req), &auth)
        .unwrap();
    assert!(matches!(
        v,
        ValidatedAuthenticator::Certificate {
            scheme: SignatureScheme::EcdsaP384Sha384,
            ..
        }
    ));
    // Spontaneous server authenticator (schemes of the TLS 1.2
    // ClientHello), replay refused.
    let cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let auth = s.exported_authenticator(None, Some(&cert)).unwrap();
    assert!(c.validate_exported_authenticator(None, &auth).is_ok());
    assert!(c.validate_exported_authenticator(None, &auth).is_err());
    // Empty authenticator.
    let req = s.exported_authenticator_request(&[]).unwrap();
    let auth = c.exported_authenticator(&req, None).unwrap();
    assert!(matches!(
        s.validate_exported_authenticator(&req, &auth).unwrap(),
        ValidatedAuthenticator::Empty { .. }
    ));
}

#[test]
fn tls12_authenticator_is_bound_to_the_connection_and_version() {
    let ca = Ca::new("EA CA");
    let (mut c12, mut s12) = connect_with(&ca, &[ProtocolVersion::Tls12]);
    let (_c12b, mut s12b) = connect_with(&ca, &[ProtocolVersion::Tls12]);
    let (_c13, mut s13) = connect(&ca);
    let cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let req = c12.exported_authenticator_request(None).unwrap();
    // Another TLS 1.2 connection, or a TLS 1.3 one: other keys.
    let auth = s12b
        .exported_authenticator(Some(&req), Some(&cert))
        .unwrap();
    assert!(
        c12.validate_exported_authenticator(Some(&req), &auth)
            .is_err()
    );
    let auth = s13.exported_authenticator(Some(&req), Some(&cert)).unwrap();
    assert!(
        c12.validate_exported_authenticator(Some(&req), &auth)
            .is_err()
    );
    // Tampered Finished.
    let mut auth = s12.exported_authenticator(Some(&req), Some(&cert)).unwrap();
    *auth.last_mut().unwrap() ^= 1;
    assert!(
        c12.validate_exported_authenticator(Some(&req), &auth)
            .is_err()
    );
}

#[test]
fn tls12_keys_use_the_prf_hash_and_rfc5705_exporter() {
    let ca = Ca::new("EA CA");
    let (c, s) = connect_with(&ca, &[ProtocolVersion::Tls12]);
    let k = Keys::export(&c.info, true).unwrap();
    let Some(Exporter::Tls12 { alg, .. }) = &c.info.exporter else {
        panic!("TLS 1.2 exporter");
    };
    assert_eq!(k.alg, *alg);
    // Handshake Context = RFC 5705 exporter, zero-length context.
    let mut hc = vec![0; alg.output_len()];
    c.export_keying_material(
        b"EXPORTER-client authenticator handshake context",
        Some(&[]),
        &mut hc,
    )
    .unwrap();
    assert_eq!(k.handshake_context.expose_secret(), hc.as_slice());
    // Both sides agree, and the roles differ.
    let ks = Keys::export(&s.info, true).unwrap();
    assert_eq!(
        ks.finished_key.expose_secret(),
        k.finished_key.expose_secret()
    );
    let kserver = Keys::export(&s.info, false).unwrap();
    assert_ne!(
        kserver.finished_key.expose_secret(),
        k.finished_key.expose_secret()
    );
}

#[test]
fn tls12_without_extended_master_secret_is_refused() {
    // Impossible by profile (the handshake refuses a peer without the
    // extension, decisions.md §1.18); a 1.2 exporter without it is
    // refused anyway (RFC 9261 §5.1, §7).
    let ca = Ca::new("EA CA");
    let (mut c, mut s) = connect_with(&ca, &[ProtocolVersion::Tls12]);
    for info in [&mut c.info, &mut s.info] {
        if let Some(Exporter::Tls12 {
            extended_master_secret,
            ..
        }) = &mut info.exporter
        {
            *extended_master_secret = false;
        }
    }
    let e = c.exported_authenticator_request(None).unwrap_err();
    assert!(e.to_string().contains("extended master secret"), "{e}");
    assert!(s.exported_authenticator_request(&[]).is_err());
    let cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    assert!(s.exported_authenticator(None, Some(&cert)).is_err());
    // A 1.2 version with a 1.3 exporter (inconsistent state): refused.
    let (c13, _s13) = connect(&ca);
    let mut info = Negotiated {
        version: Some(ProtocolVersion::Tls12),
        suite: c13.info.suite,
        ..Negotiated::default()
    };
    if let Some(Exporter::Tls13(sec)) = &c13.info.exporter {
        info.exporter = Some(Exporter::Tls13(
            crate::key_schedule::Secret::from_slice(sec.algorithm(), sec.expose_secret()).unwrap(),
        ));
    }
    assert!(Keys::export(&info, true).is_err());
}

#[test]
fn refused_before_the_handshake() {
    let ca = Ca::new("EA CA");
    let cc = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())));
    let mut c = ClientConnection::new(Arc::new(cc), HOST).unwrap();
    assert!(matches!(
        c.exported_authenticator_request(None),
        Err(Error::InvalidConfig(_))
    ));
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
