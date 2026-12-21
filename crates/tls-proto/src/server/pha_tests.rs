//! Post-handshake authentication: messages forged inside the crate
//! (requests the OpenTLS server never sends, answers the OpenTLS client
//! never sends).

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::expect_used
)]

#[path = "../../tests/common/mod.rs"]
mod common;

use crate::Error;
use crate::alert::AlertDescription;
use crate::client::ClientConnection;
use crate::codec::LenPrefix;
use crate::config::{ClientConfig, ServerConfig};
use crate::handshake::ext::{self, Extensions, typ};
use crate::handshake::msgs::{Certificate, CertificateRequest, encode_key_update};
use crate::server::ServerConnection;
use crate::sign::SingleCert;
use crate::verify::WebPkiVerifier;
use common::{Ca, Kind, pump};
use std::sync::Arc;

const HOST: &str = "serveur.example";

fn connect(ca: &Ca, pha: bool) -> (ClientConnection, ServerConnection) {
    let cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let mut cc = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())))
        .with_client_auth(ca.certified(Kind::Ed25519, "DNS:c.example", "clientAuth"));
    if pha {
        cc = cc.with_post_handshake_auth();
    }
    let sc = ServerConfig::new(Arc::new(SingleCert(cert)));
    let mut c = ClientConnection::new(Arc::new(cc), HOST).unwrap();
    let mut s = ServerConnection::new(Arc::new(sc));
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    (c, s)
}

/// Raw `CertificateRequest` with context `context`.
fn request(context: &[u8], with_sigalgs: bool) -> Vec<u8> {
    let mut e = Extensions::new();
    if with_sigalgs {
        e.push_with(typ::SIGNATURE_ALGORITHMS, |w| {
            ext::write_u16_list(w, LenPrefix::U16, &[0x0807])
        })
        .unwrap();
    }
    let mut m = Vec::new();
    CertificateRequest {
        context,
        extensions: e,
    }
    .encode(&mut m)
    .unwrap();
    m
}

/// Sends `msg` from the server to the client (the client's answer is
/// dropped: the server never asked for it).
fn to_client(c: &mut ClientConnection, s: &mut ServerConnection, msg: &[u8]) -> Result<(), Error> {
    s.core.send_handshake(msg).unwrap();
    let wire = s.take_tls();
    c.read_tls(&wire);
    let r = c.process();
    c.take_tls();
    r
}

/// Sends `msg` from the server, returns the client's error.
fn client_error(c: &mut ClientConnection, s: &mut ServerConnection, msg: &[u8]) -> Error {
    to_client(c, s, msg).unwrap_err()
}

#[test]
fn client_refuses_unexpected_or_malformed_requests() {
    let ca = Ca::new("Test CA");
    // Extension not offered.
    let (mut c, mut s) = connect(&ca, false);
    let e = client_error(&mut c, &mut s, &request(&[1; 8], true));
    assert_eq!(e.alert(), Some(AlertDescription::UnexpectedMessage));
    // Empty context.
    let (mut c, mut s) = connect(&ca, true);
    let e = client_error(&mut c, &mut s, &request(&[], true));
    assert_eq!(e.alert(), Some(AlertDescription::IllegalParameter));
    // Without signature_algorithms.
    let (mut c, mut s) = connect(&ca, true);
    let e = client_error(&mut c, &mut s, &request(&[2; 8], false));
    assert_eq!(e.alert(), Some(AlertDescription::MissingExtension));
    // Context reused.
    let (mut c, mut s) = connect(&ca, true);
    to_client(&mut c, &mut s, &request(&[3; 8], true)).unwrap();
    let e = client_error(&mut c, &mut s, &request(&[3; 8], true));
    assert_eq!(e.alert(), Some(AlertDescription::IllegalParameter));
}

#[test]
fn client_caps_the_number_of_requests() {
    let ca = Ca::new("Test CA");
    let (mut c, mut s) = connect(&ca, true);
    for i in 0..crate::client::pha::MAX_REQUESTS {
        let ctx = u32::try_from(i).unwrap().to_be_bytes();
        to_client(&mut c, &mut s, &request(&ctx, true)).unwrap();
    }
    let e = client_error(&mut c, &mut s, &request(b"one more", true));
    assert_eq!(e.alert(), Some(AlertDescription::UnexpectedMessage));
}

/// Hands the client's bytes to the server.
fn deliver(c: &mut ClientConnection, s: &mut ServerConnection) -> Result<(), Error> {
    let wire = c.take_tls();
    s.read_tls(&wire);
    s.process()
}

#[test]
fn server_checks_the_answer() {
    let ca = Ca::new("Test CA");
    let verifier = || Arc::new(WebPkiVerifier::new(ca.store()));
    // Wrong context.
    let (mut c, mut s) = connect(&ca, true);
    s.request_client_auth(verifier(), &[]).unwrap();
    s.take_tls();
    let mut m = Vec::new();
    Certificate {
        context: &[9; 32],
        entries: Vec::new(),
    }
    .encode(&mut m)
    .unwrap();
    c.core.send_handshake(&m).unwrap();
    let e = deliver(&mut c, &mut s).unwrap_err();
    assert_eq!(e.alert(), Some(AlertDescription::IllegalParameter));
    // KeyUpdate in the middle of the answer (after an empty Certificate
    // accepted by an optional verifier).
    let (mut c, mut s) = connect(&ca, true);
    s.request_client_auth(Arc::new(WebPkiVerifier::new(ca.store()).optional()), &[])
        .unwrap();
    s.take_tls();
    let context = s.pha.outstanding.as_ref().unwrap().context;
    let mut empty = Vec::new();
    Certificate {
        context: &context,
        entries: Vec::new(),
    }
    .encode(&mut empty)
    .unwrap();
    c.core.send_handshake(&empty).unwrap();
    deliver(&mut c, &mut s).unwrap();
    assert!(s.pha.answer_started());
    let mut ku = Vec::new();
    encode_key_update(false, &mut ku).unwrap();
    c.core.send_handshake(&ku).unwrap();
    let e = deliver(&mut c, &mut s).unwrap_err();
    assert_eq!(e.alert(), Some(AlertDescription::UnexpectedMessage));
    // Answer without request.
    let (mut c, mut s) = connect(&ca, true);
    c.core.send_handshake(&m).unwrap();
    let e = deliver(&mut c, &mut s).unwrap_err();
    assert_eq!(e.alert(), Some(AlertDescription::UnexpectedMessage));
}
