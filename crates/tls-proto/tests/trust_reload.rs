//! Hot-swappable trust store (`SharedTrustStore`,
//! decisions.md §1.22), in memory: client side (server authority
//! added then removed without recreating the configuration), server side
//! (mTLS), already-verified connection left intact, concurrent replacements.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

mod common;

use common::{Ca, Kind, pump};
use pki_x509::verify::TrustStore;
use std::sync::Arc;
use tls_proto::alert::AlertDescription;
use tls_proto::client::ClientConnection;
use tls_proto::config::{ClientConfig, ServerConfig};
use tls_proto::server::ServerConnection;
use tls_proto::sign::SingleCert;
use tls_proto::verify::{SharedTrustStore, WebPkiVerifier};

const HOST: &str = "serveur.example";

fn connect(
    cc: &Arc<ClientConfig>,
    sc: &Arc<ServerConfig>,
) -> (
    ClientConnection,
    ServerConnection,
    Result<(), tls_proto::Error>,
    Result<(), tls_proto::Error>,
) {
    let mut c = ClientConnection::new(Arc::clone(cc), HOST).unwrap();
    let mut s = ServerConnection::new(Arc::clone(sc));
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
}

#[test]
fn client_store_replaced() {
    let (old, new) = (Ca::new("Old CA"), Ca::new("New CA"));
    let shared = Arc::new(SharedTrustStore::new(old.store()));
    let cc = Arc::new(ClientConfig::new(Arc::new(
        WebPkiVerifier::with_shared_store(Arc::clone(&shared)),
    )));
    let cert = new.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let sc = Arc::new(ServerConfig::new(Arc::new(SingleCert(cert))));
    // Unknown server authority: refused.
    let (_, _, rc, _) = connect(&cc, &sc);
    assert!(matches!(&rc, Err(e) if e.alert() == Some(AlertDescription::UnknownCa)));
    // Replacement: same configuration, accepted.
    shared.replace(new.store());
    assert_eq!(shared.generation(), 2);
    let (mut c, mut s, rc, rs) = connect(&cc, &sc);
    rc.unwrap();
    rs.unwrap();
    // Store emptied: the already-verified connection carries on, the next
    // ones fail.
    shared.replace(TrustStore::new());
    exchange(&mut c, &mut s);
    let (_, _, rc, _) = connect(&cc, &sc);
    assert!(rc.is_err());
    assert_eq!(shared.generation(), 3);
}

#[test]
fn server_client_auth_store_replaced() {
    let ca = Ca::new("Server CA");
    let (old, new) = (Ca::new("Client CA 1"), Ca::new("Client CA 2"));
    let shared = Arc::new(SharedTrustStore::new(old.store()));
    let client_cert = new.certified(Kind::Ed25519, "DNS:client.example", "clientAuth");
    let cc = Arc::new(
        ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store()))).with_client_auth(client_cert),
    );
    let cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let sc = Arc::new(
        ServerConfig::new(Arc::new(SingleCert(cert))).with_client_auth(Arc::new(
            WebPkiVerifier::with_shared_store(Arc::clone(&shared)),
        )),
    );
    let (_, _, _, rs) = connect(&cc, &sc);
    assert!(matches!(&rs, Err(e) if e.alert() == Some(AlertDescription::UnknownCa)));
    shared.replace(new.store());
    let (mut c, mut s, rc, rs) = connect(&cc, &sc);
    rc.unwrap();
    rs.unwrap();
    assert!(!s.peer_certificates().is_empty());
    exchange(&mut c, &mut s);
}

#[test]
fn concurrent_replacements() {
    let ca = Ca::new("CA");
    let shared = Arc::new(SharedTrustStore::new(ca.store()));
    let cc = Arc::new(ClientConfig::new(Arc::new(
        WebPkiVerifier::with_shared_store(Arc::clone(&shared)),
    )));
    let cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let sc = Arc::new(ServerConfig::new(Arc::new(SingleCert(cert))));
    let writer = {
        let shared = Arc::clone(&shared);
        let store = ca.store();
        std::thread::spawn(move || {
            for _ in 0..200 {
                shared.replace(store.clone());
            }
        })
    };
    for _ in 0..8 {
        let (_, _, rc, rs) = connect(&cc, &sc);
        rc.unwrap();
        rs.unwrap();
    }
    writer.join().unwrap();
    assert_eq!(shared.generation(), 201);
}

/// Handshake with an optional session; returns the client, the server and
/// the sessions received.
fn run_with(
    cc: &Arc<ClientConfig>,
    sc: &Arc<ServerConfig>,
    session: Option<tls_proto::ticket::StoredSession>,
) -> (
    ClientConnection,
    ServerConnection,
    Vec<tls_proto::ticket::StoredSession>,
) {
    let mut c = ClientConnection::with_session(Arc::clone(cc), HOST, session).unwrap();
    let mut s = ServerConnection::new(Arc::clone(sc));
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    exchange(&mut c, &mut s);
    let sessions = c.take_sessions();
    (c, s, sessions)
}

/// §1.22: a session whose peer chain was verified under replaced anchors
/// is not resumed (full handshake, chain verified against the current
/// store), on the client side and on the server side (mTLS), in TLS 1.3
/// and TLS 1.2.
#[test]
fn resumption_after_store_replacement() {
    use tls_proto::suites::ProtocolVersion;
    use tls_proto::ticket::AeadTicketer;
    for versions in [&[ProtocolVersion::Tls13][..], &[ProtocolVersion::Tls12]] {
        let ca = Ca::new("Server CA");
        let client_ca = Ca::new("Client CA");
        let server_store = Arc::new(SharedTrustStore::new(ca.store()));
        let client_store = Arc::new(SharedTrustStore::new(client_ca.store()));
        let client_cert = client_ca.certified(Kind::P256, "DNS:client.example", "clientAuth");
        let cc = Arc::new(
            ClientConfig::new(Arc::new(WebPkiVerifier::with_shared_store(Arc::clone(
                &server_store,
            ))))
            .with_protocol_versions(versions)
            .unwrap()
            .with_client_auth(client_cert),
        );
        let cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
        let sc = Arc::new(
            ServerConfig::new(Arc::new(SingleCert(cert)))
                .with_protocol_versions(versions)
                .unwrap()
                .with_client_auth(Arc::new(WebPkiVerifier::with_shared_store(Arc::clone(
                    &client_store,
                ))))
                .with_session_tickets(Arc::new(AeadTicketer::new(3600).unwrap()), 2)
                .unwrap(),
        );
        let (_, _, mut sessions) = run_with(&cc, &sc, None);
        // Unchanged anchors: resumed.
        let (c, s, more) = run_with(&cc, &sc, sessions.pop());
        assert!(c.is_resumed() && s.is_resumed(), "{versions:?}");
        sessions.extend(more);
        // Server's client-CA store replaced (same content): the client offers
        // the ticket, the server refuses it and verifies the chain again.
        client_store.replace(client_ca.store());
        let (c, s, more) = run_with(&cc, &sc, sessions.pop());
        assert!(!c.is_resumed() && !s.is_resumed(), "{versions:?}");
        assert!(!s.peer_certificates().is_empty());
        sessions = more;
        // Client's store replaced: the session is no longer offered.
        server_store.replace(ca.store());
        let (c, s, _) = run_with(&cc, &sc, sessions.pop());
        assert!(!c.is_resumed() && !s.is_resumed(), "{versions:?}");
        // Store emptied: no resumption that would bypass the refusal.
        let (_, _, mut sessions) = run_with(&cc, &sc, None);
        server_store.replace(TrustStore::new());
        let mut c = ClientConnection::with_session(Arc::clone(&cc), HOST, sessions.pop()).unwrap();
        let mut s = ServerConnection::new(Arc::clone(&sc));
        let (rc, _) = pump(&mut c, &mut s);
        assert!(rc.is_err(), "{versions:?}");
    }
}
