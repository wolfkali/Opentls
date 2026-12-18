//! External PSKs (RFC 8446 §4.2.11, decisions.md §1.22), in memory:
//! acceptance without a certificate (the client's verifier would refuse
//! the server's), suite chosen from the PSK's hash function, unknown
//! identity (fallback to the certificate), wrong key (binder
//! refused), `HelloRetryRequest`, ticket and external PSK offered together,
//! TLS 1.2 only (PSK not offered), checks of `ExternalPsk::new`.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

mod common;

use common::{Ca, Kind, pump};
use crypto_core::digest::DigestAlgorithm;
use std::sync::Arc;
use tls_proto::alert::AlertDescription;
use tls_proto::client::ClientConnection;
use tls_proto::config::{ClientConfig, ServerConfig};
use tls_proto::kx::NamedGroup;
use tls_proto::psk::{ExternalPsk, PskStore};
use tls_proto::server::ServerConnection;
use tls_proto::sign::SingleCert;
use tls_proto::suites::{CipherSuite, ProtocolVersion};
use tls_proto::ticket::AeadTicketer;
use tls_proto::verify::WebPkiVerifier;

const HOST: &str = "objet.example";
const KEY: &[u8] = b"0123456789abcdef0123456789abcdef";

fn psk(id: &[u8], key: &[u8], hash: DigestAlgorithm) -> ExternalPsk {
    ExternalPsk::new(id, key, hash).unwrap()
}

/// Server whose certificate comes from `server_ca`; client that trusts
/// `client_ca`.
fn configs(server_ca: &Ca, client_ca: &Ca) -> (ClientConfig, ServerConfig) {
    let cert = server_ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let client = ClientConfig::new(Arc::new(WebPkiVerifier::new(client_ca.store())));
    let server = ServerConfig::new(Arc::new(SingleCert(cert)));
    (client, server)
}

fn store(list: Vec<ExternalPsk>) -> Arc<dyn PskStore> {
    Arc::new(list)
}

fn connect(
    cc: ClientConfig,
    sc: ServerConfig,
) -> (
    ClientConnection,
    ServerConnection,
    Result<(), tls_proto::Error>,
    Result<(), tls_proto::Error>,
) {
    let mut c = ClientConnection::new(Arc::new(cc), HOST).unwrap();
    let mut s = ServerConnection::new(Arc::new(sc));
    let (rc, rs) = pump(&mut c, &mut s);
    (c, s, rc, rs)
}

fn exchange(c: &mut ClientConnection, s: &mut ServerConnection) {
    c.send(b"ping").unwrap();
    let (rc, rs) = pump(c, s);
    rc.unwrap();
    rs.unwrap();
    let mut b = [0u8; 8];
    assert_eq!(s.recv(&mut b), 4);
    assert_eq!(&b[..4], b"ping");
}

#[test]
fn accepted_without_certificate() {
    // The client would not trust the server's certificate: only the
    // PSK can authenticate.
    let (cc, sc) = configs(&Ca::new("Server CA"), &Ca::new("Other CA"));
    let cc = cc.with_external_psk(psk(b"sensor-7", KEY, DigestAlgorithm::Sha256));
    let sc = sc.with_external_psks(store(vec![
        psk(b"sensor-1", b"fedcba9876543210", DigestAlgorithm::Sha256),
        psk(b"sensor-7", KEY, DigestAlgorithm::Sha256),
    ]));
    let (mut c, mut s, rc, rs) = connect(cc, sc);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.external_psk_identity(), Some(&b"sensor-7"[..]));
    assert_eq!(s.external_psk_identity(), Some(&b"sensor-7"[..]));
    assert!(!c.is_resumed() && !s.is_resumed());
    assert!(c.peer_certificates().is_empty());
    assert_eq!(c.protocol_version(), Some(ProtocolVersion::Tls13));
    exchange(&mut c, &mut s);
}

#[test]
fn suite_follows_psk_hash() {
    let ca = Ca::new("CA");
    let (cc, sc) = configs(&ca, &ca);
    let cc = cc.with_external_psk(psk(b"id", KEY, DigestAlgorithm::Sha384));
    let sc = sc
        .with_cipher_suites(&[
            CipherSuite::Tls13Aes128GcmSha256,
            CipherSuite::Tls13Aes256GcmSha384,
        ])
        .unwrap()
        .with_external_psks(store(vec![psk(b"id", KEY, DigestAlgorithm::Sha384)]));
    let (mut c, mut s, rc, rs) = connect(cc, sc);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.cipher_suite(), Some(CipherSuite::Tls13Aes256GcmSha384));
    assert_eq!(c.external_psk_identity(), Some(&b"id"[..]));
    exchange(&mut c, &mut s);
}

#[test]
fn unknown_identity_falls_back_to_certificate() {
    let ca = Ca::new("CA");
    let (cc, sc) = configs(&ca, &ca);
    let cc = cc.with_external_psk(psk(b"unknown", KEY, DigestAlgorithm::Sha256));
    // Server without a PSK, then server with other identities.
    for sc in [
        sc.clone(),
        sc.with_external_psks(store(vec![psk(b"other", KEY, DigestAlgorithm::Sha256)])),
    ] {
        let (mut c, mut s, rc, rs) = connect(cc.clone(), sc);
        rc.unwrap();
        rs.unwrap();
        assert_eq!(c.external_psk_identity(), None);
        assert!(!c.peer_certificates().is_empty());
        exchange(&mut c, &mut s);
    }
    // Fallback to an unrecognised certificate: failure.
    let (cc, sc) = configs(&Ca::new("Server CA"), &Ca::new("Other CA"));
    let cc = cc.with_external_psk(psk(b"unknown", KEY, DigestAlgorithm::Sha256));
    let (_, _, rc, _) = connect(cc, sc);
    assert!(rc.is_err());
}

#[test]
fn wrong_key_is_refused() {
    let ca = Ca::new("CA");
    let (cc, sc) = configs(&ca, &ca);
    let cc = cc.with_external_psk(psk(
        b"id",
        b"another key of 32 bytes.........",
        DigestAlgorithm::Sha256,
    ));
    let sc = sc.with_external_psks(store(vec![psk(b"id", KEY, DigestAlgorithm::Sha256)]));
    let (_, _, rc, rs) = connect(cc, sc);
    assert!(matches!(&rs, Err(e) if e.alert() == Some(AlertDescription::DecryptError)));
    assert!(matches!(
        &rc,
        Err(tls_proto::Error::AlertReceived(
            AlertDescription::DecryptError
        ))
    ));
}

#[test]
fn hello_retry_keeps_psk() {
    let ca = Ca::new("CA");
    let (cc, sc) = configs(&Ca::new("Server CA"), &ca);
    let cc = cc
        .with_groups(
            &[NamedGroup::X25519, NamedGroup::Secp384r1],
            &[NamedGroup::X25519],
        )
        .unwrap()
        .with_external_psk(psk(b"id", KEY, DigestAlgorithm::Sha256));
    let sc = sc
        .with_groups(&[NamedGroup::Secp384r1])
        .unwrap()
        .with_external_psks(store(vec![psk(b"id", KEY, DigestAlgorithm::Sha256)]));
    let (mut c, mut s, rc, rs) = connect(cc, sc);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.key_exchange_group(), Some(NamedGroup::Secp384r1));
    assert_eq!(c.external_psk_identity(), Some(&b"id"[..]));
    exchange(&mut c, &mut s);
}

#[test]
fn ticket_and_external_psk() {
    let (cc, sc) = configs(&Ca::new("Server CA"), &Ca::new("Other CA"));
    let cc = Arc::new(cc.with_external_psk(psk(b"id", KEY, DigestAlgorithm::Sha256)));
    let sc = Arc::new(
        sc.with_external_psks(store(vec![psk(b"id", KEY, DigestAlgorithm::Sha256)]))
            .with_session_tickets(Arc::new(AeadTicketer::new(600).unwrap()), 1)
            .unwrap(),
    );
    let mut c = ClientConnection::new(Arc::clone(&cc), HOST).unwrap();
    let mut s = ServerConnection::new(Arc::clone(&sc));
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    exchange(&mut c, &mut s);
    s.send(b"x").unwrap();
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    let session = c.take_sessions().pop().unwrap();
    // Ticket (identity 0) selected, external PSK offered second.
    let mut c = ClientConnection::with_session(Arc::clone(&cc), HOST, Some(session)).unwrap();
    let mut s = ServerConnection::new(Arc::clone(&sc));
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert!(c.is_resumed() && s.is_resumed());
    assert_eq!(c.external_psk_identity(), None);
    exchange(&mut c, &mut s);
}

#[test]
fn tls12_only_does_not_offer() {
    let ca = Ca::new("CA");
    let (cc, sc) = configs(&ca, &ca);
    let cc = cc
        .with_protocol_versions(&[ProtocolVersion::Tls12])
        .unwrap()
        .with_external_psk(psk(b"id", KEY, DigestAlgorithm::Sha256));
    let sc = sc
        .with_protocol_versions(&[ProtocolVersion::Tls12])
        .unwrap()
        .with_external_psks(store(vec![psk(b"id", KEY, DigestAlgorithm::Sha256)]));
    let (mut c, mut s, rc, rs) = connect(cc, sc);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.protocol_version(), Some(ProtocolVersion::Tls12));
    assert_eq!(c.external_psk_identity(), None);
    exchange(&mut c, &mut s);
}

#[test]
fn constructor_checks() {
    assert!(ExternalPsk::new(b"", KEY, DigestAlgorithm::Sha256).is_err());
    assert!(ExternalPsk::new(&[0; 1025], KEY, DigestAlgorithm::Sha256).is_err());
    assert!(ExternalPsk::new(b"id", &KEY[..15], DigestAlgorithm::Sha256).is_err());
    assert!(ExternalPsk::new(b"id", &[0; 257], DigestAlgorithm::Sha256).is_err());
    assert!(ExternalPsk::new(b"id", KEY, DigestAlgorithm::Sha512).is_err());
    let p = psk(b"id", &KEY[..16], DigestAlgorithm::Sha384);
    assert_eq!(p.identity(), b"id");
    assert!(!format!("{p:?}").contains("0123"));
}
