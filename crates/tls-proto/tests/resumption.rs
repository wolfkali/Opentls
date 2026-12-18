//! TLS 1.3 session resumption with tickets (`psk_dhe_ke`), in memory:
//! successful resumption (with and without `HelloRetryRequest`, with
//! client authentication), fallback to a full handshake
//! (expired ticket, other server, different hash function, other
//! name), tampered binder refused.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

mod common;

use common::{Ca, Kind, pump};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tls_proto::Error;
use tls_proto::alert::AlertDescription;
use tls_proto::client::ClientConnection;
use tls_proto::config::{ClientConfig, ServerConfig};
use tls_proto::kx::NamedGroup;
use tls_proto::server::ServerConnection;
use tls_proto::sign::SingleCert;
use tls_proto::suites::CipherSuite;
use tls_proto::ticket::{AeadTicketer, StoredSession, system_clock};
use tls_proto::verify::WebPkiVerifier;

const HOST: &str = "serveur.example";

fn configs(ca: &Ca) -> (ClientConfig, ServerConfig) {
    let cert = ca.certified(
        Kind::P256,
        &format!("DNS:{HOST},DNS:autre.example"),
        "serverAuth",
    );
    let client = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())));
    let server = ServerConfig::new(Arc::new(SingleCert(cert)))
        .with_session_tickets(Arc::new(AeadTicketer::new(3600).unwrap()), 2)
        .unwrap();
    (client, server)
}

/// Handshake, small exchange; returns the sessions received.
fn run(
    cc: &Arc<ClientConfig>,
    sc: &Arc<ServerConfig>,
    host: &str,
    session: Option<StoredSession>,
) -> (ClientConnection, ServerConnection, Vec<StoredSession>) {
    let mut c = ClientConnection::with_session(Arc::clone(cc), host, session).unwrap();
    let mut s = ServerConnection::new(Arc::clone(sc));
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert!(!c.is_handshaking() && !s.is_handshaking());
    c.send(b"ping").unwrap();
    s.send(b"pong").unwrap();
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    let mut buf = [0u8; 8];
    assert_eq!(s.recv(&mut buf), 4);
    assert_eq!(&buf[..4], b"ping");
    assert_eq!(c.recv(&mut buf), 4);
    assert_eq!(&buf[..4], b"pong");
    assert_eq!(c.is_resumed(), s.is_resumed());
    let sessions = c.take_sessions();
    (c, s, sessions)
}

#[test]
fn resumption_round_trip() {
    let ca = Ca::new("Test CA");
    let (cc, sc) = configs(&ca);
    let (cc, sc) = (Arc::new(cc), Arc::new(sc));
    let (c, _, mut sessions) = run(&cc, &sc, HOST, None);
    assert!(!c.is_resumed());
    assert_eq!(sessions.len(), 2);
    assert_eq!(sessions[0].server_name(), HOST);
    // Each ticket is used only once; each resumption yields new ones.
    let first = sessions.remove(0);
    let (c, s, again) = run(&cc, &sc, HOST, Some(first));
    assert!(c.is_resumed() && s.is_resumed());
    assert_eq!(c.peer_certificates().len(), 1);
    assert_eq!(again.len(), 2);
    let (c, _, _) = run(&cc, &sc, HOST, again.into_iter().next());
    assert!(c.is_resumed());
    // Exporters differ from one session to the next, equal between peers.
    let (c2, s2, _) = run(&cc, &sc, HOST, sessions.pop());
    let (mut a, mut b, mut d) = ([0u8; 16], [0u8; 16], [0u8; 16]);
    c.export_keying_material(b"x", Some(b""), &mut a).unwrap();
    c2.export_keying_material(b"x", Some(b""), &mut b).unwrap();
    s2.export_keying_material(b"x", Some(b""), &mut d).unwrap();
    assert_ne!(a, b);
    assert_eq!(b, d);
}

#[test]
fn resumption_after_hello_retry() {
    let ca = Ca::new("Test CA");
    let (cc, sc) = configs(&ca);
    let cc = Arc::new(
        cc.with_groups(
            &[NamedGroup::X25519, NamedGroup::Secp384r1],
            &[NamedGroup::X25519],
        )
        .unwrap(),
    );
    let sc = Arc::new(sc.with_groups(&[NamedGroup::Secp384r1]).unwrap());
    let (_, _, mut sessions) = run(&cc, &sc, HOST, None);
    let (c, _, _) = run(&cc, &sc, HOST, sessions.pop());
    assert!(c.is_resumed());
    assert_eq!(c.key_exchange_group(), Some(NamedGroup::Secp384r1));
}

#[test]
fn resumption_keeps_client_identity() {
    let ca = Ca::new("Test CA");
    let (cc, sc) = configs(&ca);
    let client_cert = ca.certified(Kind::Ed25519, "DNS:client.example", "clientAuth");
    let cc = Arc::new(cc.with_client_auth(client_cert));
    let sc = Arc::new(sc.with_client_auth(Arc::new(WebPkiVerifier::new(ca.store()))));
    let (_, s, mut sessions) = run(&cc, &sc, HOST, None);
    assert_eq!(s.peer_certificates().len(), 1);
    let (c, s2, _) = run(&cc, &sc, HOST, sessions.pop());
    assert!(c.is_resumed());
    assert_eq!(s2.peer_certificates(), s.peer_certificates());
}

static CLIENT_SKEW: AtomicU64 = AtomicU64::new(0);
fn client_clock() -> u64 {
    system_clock() + CLIENT_SKEW.load(Ordering::Relaxed)
}
static SERVER_SKEW: AtomicU64 = AtomicU64::new(0);
fn server_clock() -> u64 {
    system_clock() + SERVER_SKEW.load(Ordering::Relaxed)
}

#[test]
fn expired_tickets_give_full_handshakes() {
    let ca = Ca::new("Test CA");
    let (cc, sc) = configs(&ca);
    let cc = Arc::new(cc.with_clock(client_clock));
    let sc = Arc::new(sc.with_clock(server_clock));
    let (_, _, mut sessions) = run(&cc, &sc, HOST, None);
    // Expired for the client: not offered.
    CLIENT_SKEW.store(3_601_000, Ordering::Relaxed);
    let (c, _, _) = run(&cc, &sc, HOST, sessions.pop());
    assert!(!c.is_resumed());
    CLIENT_SKEW.store(0, Ordering::Relaxed);
    // Expired for the server only: offered but refused.
    SERVER_SKEW.store(3_601_000, Ordering::Relaxed);
    let (c, _, _) = run(&cc, &sc, HOST, sessions.pop());
    assert!(!c.is_resumed());
}

#[test]
fn unusable_tickets_give_full_handshakes() {
    let ca = Ca::new("Test CA");
    let (cc, sc) = configs(&ca);
    let cc = Arc::new(cc);
    let sc = Arc::new(sc);
    let (_, _, mut sessions) = run(&cc, &sc, HOST, None);
    // Other server (other ticket key).
    let (_, other) = configs(&ca);
    let (c, _, _) = run(&cc, &Arc::new(other), HOST, sessions.pop());
    assert!(!c.is_resumed());
    // Other name: the session is not offered.
    let (c, _, _) = run(&cc, &sc, "autre.example", sessions.pop());
    assert!(!c.is_resumed());
    // Different hash function (SHA-256 then SHA-384 only).
    let sha384 = Arc::new(
        ServerConfig::clone(&sc)
            .with_cipher_suites(&[CipherSuite::Tls13Aes256GcmSha384])
            .unwrap(),
    );
    let (_, _, mut sessions) = run(&cc, &sc, HOST, None);
    assert_eq!(
        sessions[0].cipher_suite(),
        CipherSuite::Tls13Aes128GcmSha256
    );
    let (c, _, _) = run(&cc, &sha384, HOST, sessions.pop());
    assert!(!c.is_resumed());
    assert_eq!(c.cipher_suite(), Some(CipherSuite::Tls13Aes256GcmSha384));
}

#[test]
fn tampered_binder_is_fatal() {
    let ca = Ca::new("Test CA");
    let (cc, sc) = configs(&ca);
    let (cc, sc) = (Arc::new(cc), Arc::new(sc));
    let (_, _, mut sessions) = run(&cc, &sc, HOST, None);
    let mut c = ClientConnection::with_session(Arc::clone(&cc), HOST, sessions.pop()).unwrap();
    let mut s = ServerConnection::new(Arc::clone(&sc));
    // The ClientHello is in plaintext and ends with the binder.
    let mut hello = c.take_tls();
    *hello.last_mut().unwrap() ^= 1;
    s.read_tls(&hello);
    assert_eq!(
        s.process(),
        Err(Error::Protocol {
            alert: AlertDescription::DecryptError,
            reason: "invalid PSK binder",
        })
    );
}
