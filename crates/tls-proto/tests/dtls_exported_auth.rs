//! Exported Authenticators (RFC 9261) on DTLS 1.3 and hardened DTLS 1.2
//! connections, in memory: both directions with the chain then verified,
//! spontaneous and empty authenticators, replay, wrong context, binding to
//! the connection, refusal before the handshake and for arguments of the
//! other role.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    missing_docs
)]

mod common;

use common::{Ca, Kind};
use std::sync::Arc;
use std::time::Instant;
use tls_proto::Error;
use tls_proto::config::{ClientConfig, ServerConfig};
use tls_proto::dtls::{DtlsConfig, DtlsConnection, DtlsVersion};
use tls_proto::exported_auth::{
    AuthenticatorRequest, ValidatedAuthenticator, authenticator_context,
};
use tls_proto::sign::SingleCert;
use tls_proto::suites::ProtocolVersion;
use tls_proto::verify::{ClientCertVerifier, ServerCertVerifier, WebPkiVerifier};

const HOST: &str = "serveur.example";

fn pair(ca: &Ca, v12: bool) -> (DtlsConnection, DtlsConnection) {
    let cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let mut client = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())));
    let mut server = ServerConfig::new(Arc::new(SingleCert(cert)));
    if v12 {
        client = client
            .with_protocol_versions(&[ProtocolVersion::Tls12])
            .unwrap();
        server = server
            .with_protocol_versions(&[ProtocolVersion::Tls12])
            .unwrap();
    }
    let cfg = DtlsConfig {
        version: if v12 {
            DtlsVersion::Dtls12
        } else {
            DtlsVersion::Dtls13
        },
        ..DtlsConfig::default()
    };
    let now = Instant::now();
    let c = DtlsConnection::client(Arc::new(client), HOST, cfg.clone(), None, now).unwrap();
    let s = DtlsConnection::server(Arc::new(server), cfg, now).unwrap();
    (c, s)
}

fn connect(ca: &Ca, v12: bool) -> (DtlsConnection, DtlsConnection) {
    let (mut c, mut s) = pair(ca, v12);
    let mut now = Instant::now();
    let mut buf = Vec::new();
    for _ in 0..50 {
        for _ in 0..100 {
            let mut moved = false;
            while c.poll_transmit(now, &mut buf).is_some() {
                moved = true;
                s.recv(now, &buf);
            }
            while s.poll_transmit(now, &mut buf).is_some() {
                moved = true;
                c.recv(now, &buf);
            }
            if !moved {
                break;
            }
        }
        if c.is_established() && s.is_established() {
            return (c, s);
        }
        let Some(t) = [c.timeout(), s.timeout()].into_iter().flatten().min() else {
            break;
        };
        now = now.max(t);
        c.handle_timeout(now);
        s.handle_timeout(now);
    }
    panic!("no connection: {:?} {:?}", c.error(), s.error());
}

fn both_directions(v12: bool) {
    let ca = Ca::new("DTLS EA CA");
    let (mut c, mut s) = connect(&ca, v12);
    let verifier = WebPkiVerifier::new(ca.store());

    // Server asks the client.
    let client_cert = ca.certified(Kind::Ed25519, "DNS:client.example", "clientAuth");
    let req = s.exported_authenticator_request(None, &[]).unwrap();
    assert_eq!(req[0], 13, "TLS handshake framing, no DTLS header");
    let auth = c
        .exported_authenticator(Some(&req), Some(&client_cert))
        .unwrap();
    let v = s
        .validate_exported_authenticator(Some(&req), &auth)
        .unwrap();
    let ValidatedAuthenticator::Certificate { chain, .. } = v else {
        panic!("empty");
    };
    assert!(verifier.verify_client_cert(&chain[0], &[]).is_ok());
    // Validated once; answered once.
    assert!(
        s.validate_exported_authenticator(Some(&req), &auth)
            .is_err()
    );
    assert!(
        c.exported_authenticator(Some(&req), Some(&client_cert))
            .is_err()
    );

    // Client asks the server for another name.
    let other = ca.certified(Kind::P384, "DNS:autre.example", "serverAuth");
    let req = c
        .exported_authenticator_request(Some("autre.example"), &[])
        .unwrap();
    assert_eq!(req[0], 17);
    assert_eq!(
        AuthenticatorRequest::parse(&req).unwrap().server_name(),
        Some("autre.example")
    );
    let auth = s.exported_authenticator(Some(&req), Some(&other)).unwrap();
    let v = c
        .validate_exported_authenticator(Some(&req), &auth)
        .unwrap();
    let ValidatedAuthenticator::Certificate { chain, .. } = v else {
        panic!("empty");
    };
    assert!(
        verifier
            .verify_server_cert(&chain[0], &[], "autre.example", None)
            .is_ok()
    );

    // Spontaneous server authenticator, then its replay.
    let cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let auth = s.exported_authenticator(None, Some(&cert)).unwrap();
    assert!(authenticator_context(&auth).unwrap().is_some());
    assert!(c.validate_exported_authenticator(None, &auth).is_ok());
    assert!(c.validate_exported_authenticator(None, &auth).is_err());

    // Empty authenticator (refusal).
    let req = s.exported_authenticator_request(None, &[]).unwrap();
    let auth = c.exported_authenticator(Some(&req), None).unwrap();
    assert!(matches!(
        s.validate_exported_authenticator(Some(&req), &auth)
            .unwrap(),
        ValidatedAuthenticator::Empty { .. }
    ));

    // Wrong context: the answer to A presented for B.
    let a = c.exported_authenticator_request(None, &[]).unwrap();
    let b = c.exported_authenticator_request(None, &[]).unwrap();
    let auth_a = s.exported_authenticator(Some(&a), Some(&cert)).unwrap();
    assert!(
        c.validate_exported_authenticator(Some(&b), &auth_a)
            .is_err()
    );
    assert!(c.validate_exported_authenticator(Some(&a), &auth_a).is_ok());

    // The connection still carries data.
    c.send(b"ping").unwrap();
}

#[test]
fn dtls13_both_directions() {
    both_directions(false);
}

#[test]
fn dtls12_both_directions() {
    both_directions(true);
}

#[test]
fn bound_to_the_connection() {
    let ca = Ca::new("DTLS EA CA");
    for v12 in [false, true] {
        let (mut c1, mut s1) = connect(&ca, v12);
        let (_c2, mut s2) = connect(&ca, v12);
        let cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
        let req = c1.exported_authenticator_request(None, &[]).unwrap();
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
}

#[test]
fn refusals() {
    let ca = Ca::new("DTLS EA CA");
    // Before the handshake.
    let (mut c, mut s) = pair(&ca, false);
    assert!(matches!(
        c.exported_authenticator_request(None, &[]),
        Err(Error::InvalidConfig(_))
    ));
    assert!(matches!(
        s.exported_authenticator_request(None, &[]),
        Err(Error::InvalidConfig(_))
    ));
    let (mut c, mut s) = connect(&ca, false);
    // Arguments of the other role.
    let name: &[u8] = &[0x30, 0];
    assert!(c.exported_authenticator_request(None, &[name]).is_err());
    assert!(s.exported_authenticator_request(Some(HOST), &[]).is_err());
    // A client never sends a spontaneous authenticator, a server never
    // validates one.
    let cert = ca.certified(Kind::P256, "DNS:client.example", "clientAuth");
    assert!(c.exported_authenticator(None, Some(&cert)).is_err());
    let auth = s.exported_authenticator(None, Some(&cert)).unwrap();
    assert!(s.validate_exported_authenticator(None, &auth).is_err());
    // Request of the wrong direction.
    let req = c.exported_authenticator_request(None, &[]).unwrap();
    assert!(c.exported_authenticator(Some(&req), Some(&cert)).is_err());
    // After closure (close_notify sent).
    c.close();
    let mut buf = Vec::new();
    while c.poll_transmit(Instant::now(), &mut buf).is_some() {}
    assert!(c.is_closed());
    assert!(c.exported_authenticator_request(None, &[]).is_err());
}
