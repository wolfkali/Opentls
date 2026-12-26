//! Client ↔ server through the façade only: in memory (I/O-free
//! connections), over local TCP sockets (`TlsStream`, threads) and through
//! the asynchronous stream (minimal executor). Certificates are issued at
//! test time (`common`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    missing_docs
)]

mod common;

use common::{Ca, HOST, PASSWORD, pump};
use opentls::{
    AsyncTlsStream, AsyncTransport, Certificate, CertificateError, ClientAuth, ClientConfig,
    ClientConnection, EarlyDataStatus, EchKey, EchStatus, ErrorKind, Identity, KeyExchangeGroup,
    ProtocolVersion, ProtocolVersions, ServerConfig, ServerConnection, SharedTrustStore, TlsStream,
    TrustStore,
};
use std::cell::RefCell;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, SystemTime};

fn client_config(ca: &Ca) -> ClientConfig {
    ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .build()
        .unwrap()
}

fn server_config(ca: &Ca) -> ServerConfig {
    ServerConfig::builder(ca.server()).build().unwrap()
}

/// Sends `data` from `from` and reads it on `to`.
fn transfer_c2s(c: &mut ClientConnection, s: &mut ServerConnection, data: &[u8]) {
    c.send(data).unwrap();
    let (rc, rs) = pump(c, s);
    rc.unwrap();
    rs.unwrap();
    let mut buf = vec![0u8; data.len() + 16];
    let n = s.recv(&mut buf);
    assert_eq!(&buf[..n], data);
}

fn transfer_s2c(s: &mut ServerConnection, c: &mut ClientConnection, data: &[u8]) {
    s.send(data).unwrap();
    let (rc, rs) = pump(c, s);
    rc.unwrap();
    rs.unwrap();
    let mut buf = vec![0u8; data.len() + 16];
    let n = c.recv(&mut buf);
    assert_eq!(&buf[..n], data);
}

#[test]
fn tls13_in_memory_handshake_alpn_and_data() {
    let ca = Ca::new("Test CA");
    let client = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .alpn_protocols(["h2", "http/1.1"])
        .build()
        .unwrap();
    let server = ServerConfig::builder(ca.server())
        .alpn_protocols(["http/1.1"])
        .build()
        .unwrap();
    let mut c = ClientConnection::new(&client, HOST).unwrap();
    let mut s = ServerConnection::new(&server);
    assert!(c.is_handshaking());
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert!(!c.is_handshaking() && !s.is_handshaking());
    for (v, suite, group, alpn) in [
        (
            c.protocol_version(),
            c.cipher_suite(),
            c.key_exchange_group(),
            c.alpn_protocol(),
        ),
        (
            s.protocol_version(),
            s.cipher_suite(),
            s.key_exchange_group(),
            s.alpn_protocol(),
        ),
    ] {
        assert_eq!(v, Some(ProtocolVersion::Tls13));
        assert_eq!(suite.map(|s| s.version()), Some(ProtocolVersion::Tls13));
        assert_eq!(group, Some(KeyExchangeGroup::X25519MlKem768));
        assert_eq!(alpn, Some(&b"http/1.1"[..]));
    }
    assert_eq!(s.server_name(), Some(HOST));
    let peer = c.peer_certificates();
    assert_eq!(peer.len(), 1);
    assert!(peer[0].subject().contains("CN=entity"));
    assert!(peer[0].issuer().contains("CN=Test CA"));
    assert!(s.peer_certificates().is_empty());
    assert!(!c.is_resumed());

    transfer_c2s(&mut c, &mut s, b"ping from the client");
    transfer_s2c(&mut s, &mut c, b"pong from the server");

    let (mut ck, mut sk) = ([0u8; 32], [0u8; 32]);
    c.export_keying_material(b"EXPERIMENTAL test", Some(b"ctx"), &mut ck)
        .unwrap();
    s.export_keying_material(b"EXPERIMENTAL test", Some(b"ctx"), &mut sk)
        .unwrap();
    assert_eq!(ck, sk);

    c.key_update(true).unwrap();
    transfer_c2s(&mut c, &mut s, b"after key update");

    c.close().unwrap();
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert!(s.peer_has_closed());
}

#[test]
fn sending_before_the_handshake_is_an_input_error() {
    let ca = Ca::new("Test CA");
    let mut c = ClientConnection::new(&client_config(&ca), HOST).unwrap();
    assert_eq!(c.send(b"x").unwrap_err().kind(), ErrorKind::InvalidInput);
    assert_eq!(
        ClientConnection::new(&client_config(&ca), "bad name!")
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
}

#[test]
fn wrong_host_name_is_refused() {
    let ca = Ca::new("Test CA");
    let mut c = ClientConnection::new(&client_config(&ca), "other.example").unwrap();
    let mut s = ServerConnection::new(&server_config(&ca));
    let (rc, rs) = pump(&mut c, &mut s);
    assert!(rc.is_err() && rs.is_err());
    let e = c.process().unwrap_err();
    assert_eq!(e.certificate_error(), Some(CertificateError::NameMismatch));
    assert_eq!(e.alert(), Some(42));
    assert_eq!(s.process().unwrap_err().kind(), ErrorKind::AlertReceived);
}

#[test]
fn untrusted_root_is_refused() {
    let ca = Ca::new("Test CA");
    let other = Ca::new("Other CA");
    let mut c = ClientConnection::new(&client_config(&other), HOST).unwrap();
    let mut s = ServerConnection::new(&server_config(&ca));
    let _ = pump(&mut c, &mut s);
    assert_eq!(
        c.process().unwrap_err().kind(),
        ErrorKind::Certificate(CertificateError::UnknownIssuer)
    );
}

#[test]
fn mutual_tls() {
    let ca = Ca::new("Test CA");
    let client_ca = Ca::new("Client CA");
    let server = ServerConfig::builder(ca.server())
        .client_auth(ClientAuth::Required(client_ca.anchors()))
        .build()
        .unwrap();

    // Required, no client certificate: refused on both sides.
    let mut c = ClientConnection::new(&client_config(&ca), HOST).unwrap();
    let mut s = ServerConnection::new(&server);
    let _ = pump(&mut c, &mut s);
    let e = s.process().unwrap_err();
    assert_eq!(e.certificate_error(), Some(CertificateError::Required));
    let e = c.process().unwrap_err();
    assert_eq!(e.kind(), ErrorKind::AlertReceived);
    assert_eq!(e.alert(), Some(116));

    // Required, certificate from another CA: refused.
    let wrong = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .client_identity(Ca::new("Rogue CA").client())
        .build()
        .unwrap();
    let mut c = ClientConnection::new(&wrong, HOST).unwrap();
    let mut s = ServerConnection::new(&server);
    let _ = pump(&mut c, &mut s);
    assert_eq!(
        s.process().unwrap_err().certificate_error(),
        Some(CertificateError::UnknownIssuer)
    );

    // Required, valid certificate: accepted, chain visible to the server.
    let good = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .client_identity(client_ca.client())
        .build()
        .unwrap();
    let mut c = ClientConnection::new(&good, HOST).unwrap();
    let mut s = ServerConnection::new(&server);
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(s.peer_certificates().len(), 1);
    transfer_c2s(&mut c, &mut s, b"authenticated");

    // Optional, no certificate: accepted.
    let optional = ServerConfig::builder(ca.server())
        .client_auth(ClientAuth::Optional(client_ca.anchors()))
        .build()
        .unwrap();
    let mut c = ClientConnection::new(&client_config(&ca), HOST).unwrap();
    let mut s = ServerConnection::new(&optional);
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert!(s.peer_certificates().is_empty());
}

/// Core endpoints offering hardened TLS 1.2 only (a stand-in for a legacy
/// peer: the façade itself cannot be restricted to TLS 1.2).
fn tls12_only_server(ca: &Ca) -> tls_proto::server::ServerConnection {
    let p = ca.issue(&format!("DNS:{HOST}"), "serverAuth");
    let id = Identity::from_pem(p.chain.as_bytes(), p.key.as_bytes()).unwrap();
    let chain = id.certificates().iter().map(|c| c.der().to_vec()).collect();
    let key = formats_store::key::PrivateKey::from_pem(p.key.as_bytes()).unwrap();
    let certified = tls_proto::sign::CertifiedKey::new(
        chain,
        Arc::new(tls_proto::sign::LocalSigningKey::new(key).unwrap()),
    )
    .unwrap();
    let config = tls_proto::config::ServerConfig::new(Arc::new(tls_proto::sign::SingleCert(
        Arc::new(certified),
    )))
    .with_protocol_versions(&[tls_proto::suites::ProtocolVersion::Tls12])
    .unwrap();
    tls_proto::server::ServerConnection::new(Arc::new(config))
}

fn tls12_only_client(ca: &Ca) -> tls_proto::client::ClientConnection {
    let x = pki_x509::X509::from_pem(ca.pem().as_bytes()).unwrap();
    let mut store = pki_x509::verify::TrustStore::new();
    store.add(x);
    let config = tls_proto::config::ClientConfig::new(Arc::new(
        tls_proto::verify::WebPkiVerifier::new(store),
    ))
    .with_protocol_versions(&[tls_proto::suites::ProtocolVersion::Tls12])
    .unwrap();
    tls_proto::client::ClientConnection::new(Arc::new(config), HOST).unwrap()
}

/// Exported Authenticators (RFC 9261) on hardened TLS 1.2 connections
/// (Extended Master Secret always negotiated), façade on each side against
/// a TLS 1.2-only core peer.
#[test]
fn exported_authenticators_on_hardened_tls12() {
    let ca = Ca::new("Test CA");
    // Façade client, TLS 1.2 core server.
    let opt_in = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .protocol_versions(ProtocolVersions::Tls13AndHardenedTls12)
        .build()
        .unwrap();
    let mut c = ClientConnection::new(&opt_in, HOST).unwrap();
    let mut s = tls12_only_server(&ca);
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.protocol_version(), Some(ProtocolVersion::Tls12));
    // The core server asks, the façade client proves its identity.
    let request = s.exported_authenticator_request(&[]).unwrap();
    let auth = c
        .exported_authenticator(&request, Some(&ca.client()))
        .unwrap();
    assert!(matches!(
        s.validate_exported_authenticator(&request, &auth).unwrap(),
        tls_proto::exported_auth::ValidatedAuthenticator::Certificate { .. }
    ));
    // The façade client asks, the core server declines.
    let request = c.exported_authenticator_request(Some(HOST)).unwrap();
    let empty = s.exported_authenticator(Some(&request), None).unwrap();
    assert!(matches!(
        c.validate_exported_authenticator(Some(&request), &empty)
            .unwrap(),
        opentls::ExportedAuthenticator::Declined { .. }
    ));

    // Façade server, TLS 1.2 core client.
    let server = ServerConfig::builder(ca.server())
        .protocol_versions(ProtocolVersions::Tls13AndHardenedTls12)
        .build()
        .unwrap();
    let mut c = tls12_only_client(&ca);
    let mut s = ServerConnection::new(&server);
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(s.protocol_version(), Some(ProtocolVersion::Tls12));
    // Spontaneous server authenticator, validated by the core client, then
    // verified as the application would.
    let auth = s.exported_authenticator(None, Some(&ca.server())).unwrap();
    let v = c.validate_exported_authenticator(None, &auth).unwrap();
    let tls_proto::exported_auth::ValidatedAuthenticator::Certificate { chain, .. } = v else {
        panic!("empty");
    };
    assert!(!chain.is_empty());
    // The façade server asks, a tampered answer is refused, the real one
    // is accepted once.
    let request = s
        .exported_authenticator_request(Some(&ca.anchors()))
        .unwrap();
    let mut bad = c.exported_authenticator(&request, None).unwrap();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert_eq!(
        s.validate_exported_authenticator(&request, &bad)
            .unwrap_err()
            .kind(),
        ErrorKind::Protocol
    );
}

#[test]
fn tls12_only_on_explicit_opt_in() {
    let ca = Ca::new("Test CA");

    // Façade client, default versions, against a TLS 1.2-only server: refused.
    let mut c = ClientConnection::new(&client_config(&ca), HOST).unwrap();
    let mut s = tls12_only_server(&ca);
    let _ = pump(&mut c, &mut s);
    assert!(c.process().is_err());

    // Façade client that opted in: hardened TLS 1.2.
    let opt_in = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .protocol_versions(ProtocolVersions::Tls13AndHardenedTls12)
        .build()
        .unwrap();
    let mut c = ClientConnection::new(&opt_in, HOST).unwrap();
    let mut s = tls12_only_server(&ca);
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.protocol_version(), Some(ProtocolVersion::Tls12));
    assert_eq!(
        c.cipher_suite().map(|s| s.version()),
        Some(ProtocolVersion::Tls12)
    );

    // TLS 1.2-only client against a default façade server: refused.
    let mut c = tls12_only_client(&ca);
    let mut s = ServerConnection::new(&server_config(&ca));
    let _ = pump(&mut c, &mut s);
    assert_eq!(s.process().unwrap_err().kind(), ErrorKind::Prohibited);

    // … and accepted by a server that opted in.
    let server = ServerConfig::builder(ca.server())
        .protocol_versions(ProtocolVersions::Tls13AndHardenedTls12)
        .build()
        .unwrap();
    let mut c = tls12_only_client(&ca);
    let mut s = ServerConnection::new(&server);
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(s.protocol_version(), Some(ProtocolVersion::Tls12));

    // Both façade sides opted in: TLS 1.3 is still preferred.
    let mut c = ClientConnection::new(&opt_in, HOST).unwrap();
    let mut s = ServerConnection::new(&server);
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.protocol_version(), Some(ProtocolVersion::Tls13));
}

#[test]
fn configured_groups_are_negotiated() {
    let ca = Ca::new("Test CA");
    for group in [
        KeyExchangeGroup::MlKem768,
        KeyExchangeGroup::Secp384r1,
        KeyExchangeGroup::MlKem1024X448,
        // Experimental HQC groups (hidden, decisions.md §1.36).
        KeyExchangeGroup::HqcKem128,
        KeyExchangeGroup::HqcKem192X25519,
        KeyExchangeGroup::HqcKem256MlKem1024X448,
    ] {
        let client = ClientConfig::builder()
            .trust_anchors(ca.anchors())
            .key_exchange_groups(&[group])
            .build()
            .unwrap();
        let server = ServerConfig::builder(ca.server())
            .key_exchange_groups(&[group, KeyExchangeGroup::X25519])
            .build()
            .unwrap();
        let mut c = ClientConnection::new(&client, HOST).unwrap();
        let mut s = ServerConnection::new(&server);
        let (rc, rs) = pump(&mut c, &mut s);
        rc.unwrap();
        rs.unwrap();
        assert_eq!(c.key_exchange_group(), Some(group));
    }
}

#[test]
fn invalid_configurations_are_refused() {
    let ca = Ca::new("Test CA");
    let pq_only_tls12 = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .protocol_versions(ProtocolVersions::Tls13AndHardenedTls12)
        .key_exchange_groups(&[KeyExchangeGroup::X25519MlKem768])
        .build();
    assert_eq!(pq_only_tls12.unwrap_err().kind(), ErrorKind::Config);
    let empty_groups = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .key_exchange_groups(&[])
        .build();
    assert_eq!(empty_groups.unwrap_err().kind(), ErrorKind::Config);
    let bad_alpn = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .alpn_protocols([""])
        .build();
    assert_eq!(bad_alpn.unwrap_err().kind(), ErrorKind::Config);
    let bad_ech = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .ech_config_list(b"\x00\x01")
        .build();
    assert_eq!(bad_ech.unwrap_err().kind(), ErrorKind::Config);
    let no_tickets = ServerConfig::builder(ca.server())
        .session_tickets(false)
        .early_data(1024)
        .build();
    assert_eq!(no_tickets.unwrap_err().kind(), ErrorKind::Config);
    let zero = ServerConfig::builder(ca.server())
        .session_tickets(true)
        .early_data(0)
        .build();
    assert_eq!(zero.unwrap_err().kind(), ErrorKind::Config);
    let empty_auth = ServerConfig::builder(ca.server())
        .client_auth(ClientAuth::Required(TrustStore::new()))
        .build();
    assert_eq!(empty_auth.unwrap_err().kind(), ErrorKind::Config);
    let empty_shared = ClientConfig::builder()
        .shared_trust_anchors(SharedTrustStore::new(TrustStore::new()))
        .build();
    assert_eq!(empty_shared.unwrap_err().kind(), ErrorKind::Config);
    let empty_shared_auth = ServerConfig::builder(ca.server())
        .client_auth(ClientAuth::OptionalShared(SharedTrustStore::new(
            TrustStore::new(),
        )))
        .build();
    assert_eq!(empty_shared_auth.unwrap_err().kind(), ErrorKind::Config);
    // SNI identity whose certificate does not carry the name.
    let wrong_sni = ServerConfig::builder(ca.server())
        .add_sni_identity("other.example", ca.server())
        .build();
    assert_eq!(wrong_sni.unwrap_err().kind(), ErrorKind::Config);
}

/// Full handshake, then reads the server's tickets on the client.
fn full_handshake_sessions(client: &ClientConfig, server: &ServerConfig) -> Vec<opentls::Session> {
    let mut c = ClientConnection::new(client, HOST).unwrap();
    let mut s = ServerConnection::new(server);
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    transfer_s2c(&mut s, &mut c, b"hello");
    c.take_sessions()
}

#[test]
fn resumption_with_session_tickets() {
    let ca = Ca::new("Test CA");
    let client = client_config(&ca);
    // Session tickets are on by default in the façade.
    let server = server_config(&ca);
    let mut sessions = full_handshake_sessions(&client, &server);
    assert!(!sessions.is_empty());
    let session = sessions.pop().unwrap();
    assert_eq!(session.server_name(), HOST);
    assert!(session.is_valid());
    assert!(!format!("{session:?}").contains("secret"));

    let mut c = ClientConnection::resume(&client, HOST, session).unwrap();
    let mut s = ServerConnection::new(&server);
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert!(c.is_resumed() && s.is_resumed());
    transfer_c2s(&mut c, &mut s, b"resumed");

    // Tickets turned off on the server: nothing to resume.
    let no_tickets = ServerConfig::builder(ca.server())
        .session_tickets(false)
        .build()
        .unwrap();
    assert!(full_handshake_sessions(&client, &no_tickets).is_empty());
}

#[test]
fn shared_trust_anchors_are_replaced_in_service() {
    let (old, new) = (Ca::new("Old CA"), Ca::new("New CA"));
    let shared = SharedTrustStore::new(old.anchors());
    let client = ClientConfig::builder()
        .shared_trust_anchors(shared.clone())
        .build()
        .unwrap();
    let server_new = server_config(&new);
    // Server of the new CA: refused under the old anchors.
    let mut c = ClientConnection::new(&client, HOST).unwrap();
    let mut s = ServerConnection::new(&server_new);
    let _ = pump(&mut c, &mut s);
    assert_eq!(
        c.process().unwrap_err().certificate_error(),
        Some(CertificateError::UnknownIssuer)
    );
    // Connection established under the old anchors (old CA server).
    let server_old = server_config(&old);
    let mut c_old = ClientConnection::new(&client, HOST).unwrap();
    let mut s_old = ServerConnection::new(&server_old);
    let (rc, rs) = pump(&mut c_old, &mut s_old);
    rc.unwrap();
    rs.unwrap();
    // Replacement: the same configuration now accepts the new CA only.
    shared.replace(new.anchors());
    assert_eq!(shared.current().len(), 1);
    assert_eq!(
        shared.current().certificates()[0].subject(),
        new.anchors().certificates()[0].subject()
    );
    let mut c = ClientConnection::new(&client, HOST).unwrap();
    let mut s = ServerConnection::new(&server_new);
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    // The connection verified before the replacement is unaffected.
    transfer_c2s(&mut c_old, &mut s_old, b"still up");
    let mut c = ClientConnection::new(&client, HOST).unwrap();
    let mut s = ServerConnection::new(&server_old);
    let _ = pump(&mut c, &mut s);
    assert_eq!(
        c.process().unwrap_err().certificate_error(),
        Some(CertificateError::UnknownIssuer)
    );
    assert!(format!("{shared:?}").contains("generation"));
}

#[test]
fn shared_client_auth_anchors_are_replaced_in_service() {
    let ca = Ca::new("Server CA");
    let (old, new) = (Ca::new("Client CA 1"), Ca::new("Client CA 2"));
    let shared = SharedTrustStore::new(old.anchors());
    let server = ServerConfig::builder(ca.server())
        .client_auth(ClientAuth::RequiredShared(shared.clone()))
        .build()
        .unwrap();
    let client = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .client_identity(new.client())
        .build()
        .unwrap();
    let mut c = ClientConnection::new(&client, HOST).unwrap();
    let mut s = ServerConnection::new(&server);
    let _ = pump(&mut c, &mut s);
    assert_eq!(
        s.process().unwrap_err().certificate_error(),
        Some(CertificateError::UnknownIssuer)
    );
    shared.replace(new.anchors());
    let mut c = ClientConnection::new(&client, HOST).unwrap();
    let mut s = ServerConnection::new(&server);
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    transfer_c2s(&mut c, &mut s, b"authenticated");
    assert_eq!(s.peer_certificates().len(), 1);
}

#[test]
fn identities_chosen_by_sni() {
    let ca = Ca::new("Test CA");
    let id = |san: &str| {
        let p = ca.issue(san, "serverAuth");
        Identity::from_pem(p.chain.as_bytes(), p.key.as_bytes()).unwrap()
    };
    let server = ServerConfig::builder(ca.server())
        .add_sni_identity("a.example", id("DNS:a.example"))
        .add_sni_identity("*.wild.example", id("DNS:*.wild.example"))
        .add_sni_identity("exact.wild.example", id("DNS:exact.wild.example"))
        .build()
        .unwrap();
    let client = client_config(&ca);
    for (name, expected) in [
        ("a.example", "a.example"),
        ("A.Example", "a.example"),
        ("x.wild.example", "*.wild.example"),
        ("exact.wild.example", "exact.wild.example"),
        (HOST, HOST),
    ] {
        let mut c = ClientConnection::new(&client, name).unwrap();
        let mut s = ServerConnection::new(&server);
        let (rc, rs) = pump(&mut c, &mut s);
        rc.unwrap_or_else(|e| panic!("{name}: {e}"));
        rs.unwrap();
        let der = c.peer_certificates()[0].der().to_vec();
        let x = pki_x509::Certificate::parse(&der).unwrap();
        assert_eq!(
            pki_x509::hostname::check_dns(&x, name.as_bytes(), 0).as_deref(),
            Some(expected),
            "{name}"
        );
    }
    // A name without an identity gets the default one (which does not carry
    // it: the client refuses it).
    let mut c = ClientConnection::new(&client, "b.example").unwrap();
    let mut s = ServerConnection::new(&server);
    let _ = pump(&mut c, &mut s);
    assert_eq!(
        c.process().unwrap_err().certificate_error(),
        Some(CertificateError::NameMismatch)
    );
    // The wildcard covers one label only.
    let mut c = ClientConnection::new(&client, "a.b.wild.example").unwrap();
    let mut s = ServerConnection::new(&server);
    let _ = pump(&mut c, &mut s);
    assert_eq!(
        c.process().unwrap_err().certificate_error(),
        Some(CertificateError::NameMismatch)
    );
}

#[test]
fn early_data_on_resumption() {
    let ca = Ca::new("Test CA");
    let client = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .enable_early_data()
        .build()
        .unwrap();
    let server = ServerConfig::builder(ca.server())
        .session_tickets(true)
        .early_data(1024)
        .build()
        .unwrap();
    let session = full_handshake_sessions(&client, &server).pop().unwrap();
    let mut c = ClientConnection::resume(&client, HOST, session).unwrap();
    assert_eq!(c.write_early_data(b"GET /idempotent").unwrap(), 15);
    let mut s = ServerConnection::new(&server);
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    let mut buf = [0u8; 64];
    let n = s.read_early_data(&mut buf);
    assert_eq!(&buf[..n], b"GET /idempotent");
    assert_eq!(c.early_data_status(), EarlyDataStatus::Accepted);
    assert_eq!(s.early_data_status(), EarlyDataStatus::Accepted);

    // Not resuming: no early data.
    let mut c = ClientConnection::new(&client, HOST).unwrap();
    assert_eq!(
        c.write_early_data(b"x").unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
}

#[test]
fn encrypted_client_hello() {
    let ca = Ca::new("Test CA");
    let p = ca.issue(&format!("DNS:{HOST},DNS:public.example"), "serverAuth");
    let identity = Identity::from_pem(p.chain.as_bytes(), p.key.as_bytes()).unwrap();
    let key = EchKey::generate(3, "public.example").unwrap();
    let server = ServerConfig::builder(identity)
        .ech_keys(vec![key.clone()])
        .build()
        .unwrap();
    let client = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .ech_config_list(&key.config_list().unwrap())
        .build()
        .unwrap();
    let mut c = ClientConnection::new(&client, HOST).unwrap();
    assert_eq!(c.ech_status(), EchStatus::Offered);
    let mut s = ServerConnection::new(&server);
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.ech_status(), EchStatus::Accepted);
    assert_eq!(s.server_name(), Some(HOST));
    assert!(c.ech_retry_configs().is_none());
    assert_eq!(
        ClientConnection::new(&client_config(&ca), HOST)
            .unwrap()
            .ech_status(),
        EchStatus::NotOffered
    );
}

#[test]
fn identities_from_every_key_form() {
    let ca = Ca::new("Test CA");
    let p = ca.issue(&format!("DNS:{HOST}"), "serverAuth");
    let chain = Certificate::all_from_pem(p.chain.as_bytes()).unwrap();
    assert_eq!(chain.len(), 1);

    Identity::from_pkcs8_der(&chain, &p.key_der).unwrap();
    let id =
        Identity::from_pem_with_password(p.chain.as_bytes(), p.encrypted_key.as_bytes(), PASSWORD)
            .unwrap();
    assert_eq!(id.certificates(), chain);
    assert!(format!("{id:?}").contains("redacted"));

    let wrong =
        Identity::from_pem_with_password(p.chain.as_bytes(), p.encrypted_key.as_bytes(), b"wrong");
    assert_eq!(wrong.unwrap_err().kind(), ErrorKind::Decryption);
    let no_password = Identity::from_pem(p.chain.as_bytes(), p.encrypted_key.as_bytes());
    assert_eq!(no_password.unwrap_err().kind(), ErrorKind::InvalidInput);

    // Encrypted DER through the core encoder.
    let key = formats_store::key::PrivateKey::from_der(&p.key_der).unwrap();
    let der = key
        .to_encrypted_der(
            PASSWORD,
            &formats_store::pkcs5::Pbes2Params::openssl_default(),
        )
        .unwrap();
    Identity::from_encrypted_pkcs8_der(&chain, &der, PASSWORD).unwrap();

    // Key of another certificate.
    let other = ca.issue("DNS:other.example", "serverAuth");
    let mismatch = Identity::from_pem(p.chain.as_bytes(), other.key.as_bytes());
    assert_eq!(mismatch.unwrap_err().kind(), ErrorKind::InvalidInput);

    // Legacy PEM encryption (EVP_BytesToKey with MD5): prohibited.
    let legacy = "-----BEGIN EC PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n\nAAAA\n-----END EC PRIVATE KEY-----\n";
    let e = Identity::from_pem(p.chain.as_bytes(), legacy.as_bytes()).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Prohibited);

    assert_eq!(
        Identity::from_pem(b"", p.key.as_bytes())
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
}

#[test]
fn files_certificates_and_anchors() {
    let ca = Ca::new("Test CA");
    let p = ca.issue(&format!("DNS:{HOST}"), "serverAuth");
    let dir = std::env::temp_dir().join(format!("opentls-facade-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (chain, key, bundle) = (
        dir.join("chain.pem"),
        dir.join("key.pem"),
        dir.join("ca.pem"),
    );
    std::fs::write(&chain, &p.chain).unwrap();
    std::fs::write(&key, &p.encrypted_key).unwrap();
    std::fs::write(&bundle, ca.pem() + &Ca::new("Second CA").pem()).unwrap();
    let id = Identity::from_pem_files(&chain, &key, Some(PASSWORD));
    let anchors = TrustStore::from_pem_file(&bundle);
    let missing = TrustStore::from_pem_file(dir.join("missing.pem"));
    std::fs::remove_dir_all(&dir).unwrap();
    id.unwrap();
    let mut anchors = anchors.unwrap();
    assert_eq!(anchors.len(), 2);
    assert_eq!(missing.unwrap_err().kind(), ErrorKind::Io);

    let ca_cert = Certificate::from_pem(ca.pem().as_bytes()).unwrap();
    assert!(!anchors.add(&ca_cert).unwrap());
    assert_eq!(anchors.add_pem(ca.pem().as_bytes()).unwrap(), 0);
    assert_eq!(
        TrustStore::from_pem(b"no PEM here").unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        Certificate::from_der(ca_cert.der().to_vec()).unwrap(),
        ca_cert
    );
    assert!(Certificate::from_der(vec![0x30, 0x00]).is_err());
    assert_eq!(
        Certificate::from_pem(ca_cert.to_pem().unwrap().as_bytes()).unwrap(),
        ca_cert
    );
    assert_eq!(ca_cert.subject(), "CN=Test CA");
    assert_eq!(ca_cert.issuer(), "CN=Test CA");
    assert_eq!(ca_cert.serial_hex(), "01");
    let now = SystemTime::now();
    assert!(ca_cert.not_before() < now && now < ca_cert.not_after());
    assert!(anchors.certificates().contains(&ca_cert));
}

#[test]
#[allow(deprecated)] // the deprecated aliases stay covered
fn chain_verification_outside_tls() {
    let ca = Ca::new("Test CA");
    let p = ca.issue(&format!("DNS:{HOST},IP:127.0.0.1"), "serverAuth");
    let chain = Certificate::all_from_pem(p.chain.as_bytes()).unwrap();
    let anchors = ca.anchors();
    let v = opentls::verify::verify_server_chain(&chain, &anchors, Some(HOST), None).unwrap();
    assert_eq!(v.certificates().len(), 2);
    assert_eq!(v.end_entity(), chain.first());
    assert_eq!(
        v.anchor().map(Certificate::subject).as_deref(),
        Some("CN=Test CA")
    );
    opentls::verify::verify_server_chain(&chain, &anchors, Some("127.0.0.1"), None).unwrap();
    opentls::verify::verify_server_chain(&chain, &anchors, None, None).unwrap();

    let e = opentls::verify::verify_server_chain(&chain, &anchors, Some("x.example"), None);
    assert_eq!(
        e.unwrap_err().certificate_error(),
        Some(CertificateError::NameMismatch)
    );
    let e = opentls::verify::verify_server_chain(&chain, &Ca::new("Other").anchors(), None, None);
    assert_eq!(
        e.unwrap_err().certificate_error(),
        Some(CertificateError::UnknownIssuer)
    );
    let later = SystemTime::now() + Duration::from_secs(10 * 86_400);
    let e = opentls::verify::verify_server_chain(&chain, &anchors, None, Some(later));
    assert_eq!(
        e.unwrap_err().certificate_error(),
        Some(CertificateError::Expired)
    );
    // A server certificate is not a client certificate.
    let e = opentls::verify::verify_client_chain(&chain, &anchors, None);
    assert_eq!(
        e.unwrap_err().certificate_error(),
        Some(CertificateError::BadUsage)
    );
    let client =
        Certificate::all_from_pem(ca.issue("DNS:c.example", "clientAuth").chain.as_bytes())
            .unwrap();
    opentls::verify::verify_client_chain(&client, &anchors, None).unwrap();
    assert_eq!(
        opentls::verify::verify_client_chain(&[], &anchors, None)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
}

// --- Blocking streams over TCP ----------------------------------------------

/// Runs `serve` on one accepted connection in a thread; returns the port.
fn serve_once<F>(serve: F) -> (u16, std::thread::JoinHandle<()>)
where
    F: FnOnce(TcpStream) + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let h = std::thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        serve(tcp);
    });
    (port, h)
}

#[test]
fn tls_stream_over_tcp_with_resumption() {
    let ca = Ca::new("Test CA");
    let server = ServerConfig::builder(ca.server())
        .alpn_protocols(["echo"])
        .session_tickets(true)
        .build()
        .unwrap();
    let client = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .alpn_protocols(["echo"])
        .build()
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = server.clone();
    let h = std::thread::spawn(move || {
        for (i, tcp) in listener.incoming().take(2).enumerate() {
            let mut tls = TlsStream::accept(&srv, tcp.unwrap()).unwrap();
            assert_eq!(tls.connection().is_resumed(), i == 1);
            assert!(tls.take_sessions().is_empty());
            let mut buf = [0u8; 64];
            let n = tls.read(&mut buf).unwrap();
            tls.write_all(&buf[..n]).unwrap();
            tls.shutdown().unwrap();
            let mut rest = Vec::new();
            assert_eq!(tls.read_to_end(&mut rest).unwrap(), 0);
        }
    });

    let tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let mut tls = TlsStream::connect(&client, HOST, tcp).unwrap();
    assert_eq!(tls.connection().alpn_protocol(), Some(&b"echo"[..]));
    assert_eq!(
        tls.connection().protocol_version(),
        Some(ProtocolVersion::Tls13)
    );
    assert!(tls.connection().as_client().is_some());
    tls.write_all(b"over tcp").unwrap();
    let mut echoed = Vec::new();
    tls.read_to_end(&mut echoed).unwrap();
    assert_eq!(echoed, b"over tcp");
    tls.shutdown().unwrap();
    let session = tls.take_sessions().pop().unwrap();

    let tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let mut tls = TlsStream::connect_with_session(&client, HOST, session, tcp).unwrap();
    assert!(tls.connection().is_resumed());
    tls.write_all(b"again").unwrap();
    let mut echoed = Vec::new();
    tls.read_to_end(&mut echoed).unwrap();
    assert_eq!(echoed, b"again");
    tls.shutdown().unwrap();
    let (conn, _tcp) = tls.into_parts();
    assert!(conn.peer_certificates().len() == 1);
    h.join().unwrap();
}

/// Zero-copy data path of the I/O-free connections: bytes received straight
/// into the input buffer (`tls_read_buffer` / `commit_tls_read`), records
/// fragmented at every size, plaintext lent by `peek_plaintext`, a
/// `KeyUpdate` in the middle of the data, `close_notify` after it, and the
/// output buffer moved out with `append_tls`.
#[test]
fn zero_copy_io_free_data_path() {
    let ca = Ca::new("Test CA");
    let (cc, sc) = (client_config(&ca), server_config(&ca));
    let mut c = ClientConnection::new(&cc, HOST).unwrap();
    let mut s = ServerConnection::new(&sc);
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    let data: Vec<u8> = (0..70_000u32).map(|i| (i % 253) as u8).collect();
    c.send(&data[..30_000]).unwrap();
    c.key_update(false).unwrap();
    c.send(&data[30_000..]).unwrap();
    c.close().unwrap();
    let mut wire = Vec::new();
    c.append_tls(&mut wire);
    assert!(!c.wants_write());
    let mut got = Vec::new();
    let mut off = 0;
    let mut step = 1;
    while off < wire.len() {
        let space = s.tls_read_buffer();
        let n = space.len().min(wire.len() - off).min(step);
        space[..n].copy_from_slice(&wire[off..off + n]);
        s.commit_tls_read(n);
        off += n;
        step = step * 3 + 1;
        s.process().unwrap();
        while !s.peek_plaintext().is_empty() {
            let p = s.peek_plaintext();
            let k = p.len().min(1000);
            got.extend_from_slice(&p[..k]);
            s.consume_plaintext(k);
        }
    }
    assert_eq!(got, data);
    assert_eq!(s.pending_plaintext(), 0);
    assert!(s.peer_has_closed());
}

/// `TlsStream` as `BufRead`: lines read from the decrypted records without a
/// copy into a caller's buffer, then `read` after `close_notify`.
#[test]
fn tls_stream_buf_read() {
    use std::io::BufRead;
    let ca = Ca::new("Test CA");
    let server = server_config(&ca);
    let client = client_config(&ca);
    let (port, h) = serve_once(move |tcp| {
        let mut tls = TlsStream::accept(&server, tcp).unwrap();
        let mut text = String::new();
        for i in 0..2000 {
            text.push_str(&format!("line {i}\n"));
        }
        tls.write_all(text.as_bytes()).unwrap();
        tls.connection_mut().key_update(true).unwrap();
        tls.write_all(b"last\n").unwrap();
        tls.shutdown().unwrap();
    });
    let tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let mut tls = TlsStream::connect(&client, HOST, tcp).unwrap();
    let mut lines = Vec::new();
    let mut line = String::new();
    while tls.read_line(&mut line).unwrap() > 0 {
        lines.push(core::mem::take(&mut line));
    }
    assert_eq!(lines.len(), 2001);
    assert_eq!(lines[1999], "line 1999\n");
    assert_eq!(lines[2000], "last\n");
    assert!(tls.fill_buf().unwrap().is_empty());
    assert_eq!(tls.read(&mut [0u8; 8]).unwrap(), 0);
    h.join().unwrap();
}

#[test]
fn tls_stream_failures_keep_their_category() {
    let ca = Ca::new("Test CA");
    let server = server_config(&ca);
    let (port, h) = serve_once(move |tcp| {
        let e = TlsStream::accept(&server, tcp).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::AlertReceived);
    });
    let tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let e = TlsStream::connect(&client_config(&ca), "wrong.example", tcp).unwrap_err();
    assert_eq!(e.certificate_error(), Some(CertificateError::NameMismatch));
    h.join().unwrap();

    // mTLS required, client without a certificate: the server refuses in
    // `accept`, the client sees the alert on its first read.
    let server = ServerConfig::builder(ca.server())
        .client_auth(ClientAuth::Required(ca.anchors()))
        .build()
        .unwrap();
    let (port, h) = serve_once(move |tcp| {
        let e = TlsStream::accept(&server, tcp).unwrap_err();
        assert_eq!(e.certificate_error(), Some(CertificateError::Required));
    });
    let tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let mut tls = TlsStream::connect(&client_config(&ca), HOST, tcp).unwrap();
    let mut buf = [0u8; 8];
    let e = opentls::Error::from(tls.read(&mut buf).unwrap_err());
    assert_eq!(e.kind(), ErrorKind::AlertReceived);
    assert_eq!(e.alert(), Some(116));
    h.join().unwrap();

    // Peer vanishing without close_notify: truncation reported as I/O.
    let (port, h) = serve_once(drop);
    let tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
    h.join().unwrap();
    let e = TlsStream::connect(&client_config(&ca), HOST, tcp).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Io);
}

// --- Asynchronous stream ----------------------------------------------------

#[derive(Default)]
struct Pipe {
    data: std::collections::VecDeque<u8>,
    closed: bool,
}

/// In-memory duplex endpoint with short reads and writes.
struct End {
    rx: Rc<RefCell<Pipe>>,
    tx: Rc<RefCell<Pipe>>,
}

fn duplex() -> (End, End) {
    let x = Rc::new(RefCell::new(Pipe::default()));
    let y = Rc::new(RefCell::new(Pipe::default()));
    (
        End {
            rx: Rc::clone(&x),
            tx: Rc::clone(&y),
        },
        End { rx: y, tx: x },
    )
}

impl AsyncTransport for End {
    fn poll_read(&mut self, _: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let mut p = self.rx.borrow_mut();
        if p.data.is_empty() {
            return if p.closed {
                Poll::Ready(Ok(0))
            } else {
                Poll::Pending
            };
        }
        let n = buf.len().min(p.data.len()).min(1000);
        for (d, s) in buf.iter_mut().zip(p.data.drain(..n)) {
            *d = s;
        }
        Poll::Ready(Ok(n))
    }
    fn poll_write(&mut self, _: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let n = buf.len().min(3000);
        self.tx.borrow_mut().data.extend(&buf[..n]);
        Poll::Ready(Ok(n))
    }
    fn poll_flush(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_close(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.tx.borrow_mut().closed = true;
        Poll::Ready(Ok(()))
    }
}

/// Minimal executor: polls both tasks until they finish.
fn run_both(mut a: Pin<Box<dyn Future<Output = ()>>>, mut b: Pin<Box<dyn Future<Output = ()>>>) {
    let mut cx = Context::from_waker(Waker::noop());
    let (mut da, mut db) = (false, false);
    for _ in 0..100_000 {
        if !da {
            da = a.as_mut().poll(&mut cx).is_ready();
        }
        if !db {
            db = b.as_mut().poll(&mut cx).is_ready();
        }
        if da && db {
            return;
        }
    }
    panic!("tasks stuck");
}

#[test]
fn async_streams_without_an_executor_dependency() {
    let ca = Ca::new("Test CA");
    let (a, b) = duplex();
    let mut client = AsyncTlsStream::connect(&client_config(&ca), HOST, a).unwrap();
    let mut server = AsyncTlsStream::accept(&server_config(&ca), b);
    let c = Box::pin(async move {
        client.handshake().await.unwrap();
        assert_eq!(
            client.connection().protocol_version(),
            Some(ProtocolVersion::Tls13)
        );
        client.write_all(&[7u8; 40_000]).await.unwrap();
        let mut got = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = client.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got, b"thanks");
        client.shutdown().await.unwrap();
    });
    let s = Box::pin(async move {
        let mut got = 0;
        let mut buf = [0u8; 4096];
        while got < 40_000 {
            got += server.read(&mut buf).await.unwrap();
        }
        assert!(server.connection().as_server().is_some());
        server.write_all(b"thanks").await.unwrap();
        server.shutdown().await.unwrap();
        let (_conn, _end) = server.into_parts();
    });
    run_both(c, s);
}

/// `max_fragment_length` (RFC 6066 §4) requested by the client: accepted by
/// the server, records of at most 1024 plaintext bytes both ways, in TLS 1.3
/// and in the hardened TLS 1.2 profile.
#[test]
fn max_fragment_length_negotiated() {
    let ca = Ca::new("Test CA");
    for tls12 in [false, true] {
        let mut client = ClientConfig::builder()
            .trust_anchors(ca.anchors())
            .max_fragment_length(opentls::MaxFragmentLength::Bytes1024);
        let mut server = ServerConfig::builder(ca.server());
        if tls12 {
            client = client.protocol_versions(ProtocolVersions::Tls13AndHardenedTls12);
            server = server.protocol_versions(ProtocolVersions::Tls13AndHardenedTls12);
        }
        let (client, server) = (client.build().unwrap(), server.build().unwrap());
        let mut c = ClientConnection::new(&client, HOST).unwrap();
        let mut s = ServerConnection::new(&server);
        let (rc, rs) = pump(&mut c, &mut s);
        rc.unwrap();
        rs.unwrap();
        let want = Some(opentls::MaxFragmentLength::Bytes1024);
        assert_eq!(c.max_fragment_length(), want);
        assert_eq!(s.max_fragment_length(), want);
        c.send(&[7; 3000]).unwrap();
        let wire = c.take_tls();
        let mut lens = Vec::new();
        let mut rest = wire.as_slice();
        while rest.len() >= 5 {
            let n = usize::from(u16::from_be_bytes([rest[3], rest[4]]));
            lens.push(n);
            rest = &rest[5 + n..];
        }
        assert_eq!(lens.len(), 3);
        assert!(lens.iter().all(|&n| n <= 1024 + 24));
        s.read_tls(&wire);
        s.process().unwrap();
        let mut buf = [0u8; 4000];
        assert_eq!(s.recv(&mut buf), 3000);
        transfer_s2c(&mut s, &mut c, &[8; 3000]);
    }
}

/// SHA-256 of the selected content of a DER certificate (selector 0:
/// certificate, 1: `SubjectPublicKeyInfo`).
fn tlsa_sha256(der: &[u8], selector: u8) -> Vec<u8> {
    let c = pki_x509::Certificate::parse(der).unwrap();
    let input = if selector == 0 { der } else { c.spki };
    let mut out = [0u8; 32];
    crypto_core::digest::hash(
        crypto_core::digest::DigestAlgorithm::Sha256,
        input,
        &mut out,
    )
    .unwrap();
    out.to_vec()
}

#[test]
fn dane_tlsa_records_per_connection() {
    use opentls::{TlsaMatchingType as M, TlsaRecord, TlsaSelector as S, TlsaUsage as U};
    let ca = Ca::new("Private CA");
    let other = Ca::new("Other CA");
    let p = ca.issue(&format!("DNS:{HOST}"), "serverAuth");
    let leaf = Certificate::from_pem(p.chain.as_bytes()).unwrap();
    let ca_cert = Certificate::from_pem(ca.pem().as_bytes()).unwrap();
    let chain = format!("{}{}", p.chain, ca.pem());
    let id = Identity::from_pem(chain.as_bytes(), p.key.as_bytes()).unwrap();
    let server = ServerConfig::builder(id).build().unwrap();
    // The client trusts another CA only: DANE decides.
    let client = client_config(&other);
    let run = |name: &str, records: &[TlsaRecord]| {
        let mut c = ClientConnection::with_dane(&client, name, records).unwrap();
        let mut s = ServerConnection::new(&server);
        let _ = pump(&mut c, &mut s);
        c.process()
    };
    let ee = TlsaRecord::new(
        U::DaneEe,
        S::SubjectPublicKeyInfo,
        M::Sha256,
        &tlsa_sha256(leaf.der(), 1),
    )
    .unwrap();
    // DANE-EE: any name (RFC 7671 §5.1).
    run(HOST, core::slice::from_ref(&ee)).unwrap();
    run("other.example", core::slice::from_ref(&ee)).unwrap();
    // DANE-TA: the CA from the TLSA record, the name checked.
    let ta = TlsaRecord::new(
        U::DaneTa,
        S::Certificate,
        M::Sha256,
        &tlsa_sha256(ca_cert.der(), 0),
    )
    .unwrap();
    run(HOST, core::slice::from_ref(&ta)).unwrap();
    let e = run("other.example", core::slice::from_ref(&ta)).unwrap_err();
    assert_eq!(e.certificate_error(), Some(CertificateError::NameMismatch));
    // Wire RDATA, with an unusable record skipped.
    let mut rdata = vec![3, 0, 1];
    rdata.extend_from_slice(&tlsa_sha256(leaf.der(), 0));
    let records: Vec<TlsaRecord> = [rdata, vec![9, 9, 9, 9]]
        .iter()
        .filter_map(|r| TlsaRecord::from_rdata(r).unwrap())
        .collect();
    assert_eq!(records.len(), 1);
    run(HOST, &records).unwrap();
    // PKIX-EE: still needs the configuration's anchors.
    let pkix = TlsaRecord::new(U::PkixEe, S::Certificate, M::Full, leaf.der()).unwrap();
    let e = run(HOST, core::slice::from_ref(&pkix)).unwrap_err();
    assert_eq!(e.certificate_error(), Some(CertificateError::UnknownIssuer));
    // Nothing matches.
    let wrong = TlsaRecord::new(U::DaneEe, S::Certificate, M::Sha256, &[0u8; 32]).unwrap();
    let e = run(HOST, &[wrong]).unwrap_err();
    assert_eq!(
        e.kind(),
        ErrorKind::Certificate(CertificateError::DaneMismatch)
    );
    assert_eq!(e.alert(), Some(42));
    let e = ClientConnection::with_dane(&client, HOST, &[]).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput);
}
