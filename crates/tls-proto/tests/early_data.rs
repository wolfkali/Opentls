//! TLS 1.3 early data (0-RTT, RFC 8446 §4.2.10, §8; decisions.md
//! §1.20), in memory: acceptance, single-use ticket, refusal (server
//! without 0-RTT, `HelloRetryRequest`, different ALPN, inconsistent age) with
//! skipping of the refused data, advertised limit exceeded.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

mod common;

use common::{Ca, Kind, pump};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tls_proto::EarlyDataStatus;
use tls_proto::Error;
use tls_proto::alert::AlertDescription;
use tls_proto::client::ClientConnection;
use tls_proto::config::{ClientConfig, ServerConfig};
use tls_proto::kx::NamedGroup;
use tls_proto::server::ServerConnection;
use tls_proto::sign::SingleCert;
use tls_proto::ticket::{AeadTicketer, StoredSession, StrikeRegister, system_clock};
use tls_proto::verify::WebPkiVerifier;

const HOST: &str = "serveur.example";

struct Env {
    client: ClientConfig,
    server: ServerConfig,
}

/// Client with 0-RTT, server with tickets (0-RTT is added by the
/// tests); both configurations share the ticket key.
fn env(ca: &Ca) -> (Env, Arc<AeadTicketer>) {
    let cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let ticketer = Arc::new(AeadTicketer::new(3600).unwrap());
    let client = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())))
        .with_alpn(&[b"a", b"b"])
        .unwrap()
        .with_early_data();
    let server = ServerConfig::new(Arc::new(SingleCert(cert)))
        .with_alpn(&[b"a"])
        .unwrap()
        .with_session_tickets(ticketer.clone(), 2)
        .unwrap();
    (Env { client, server }, ticketer)
}

/// Full handshake; returns the tickets received.
fn first(cc: &Arc<ClientConfig>, sc: &Arc<ServerConfig>) -> Vec<StoredSession> {
    let mut c = ClientConnection::new(Arc::clone(cc), HOST).unwrap();
    let mut s = ServerConnection::new(Arc::clone(sc));
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    // The tickets follow the client Finished.
    s.send(b"x").unwrap();
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    c.take_sessions()
}

/// Resumption with `early` as early data; returns both connections
/// and the handshake results.
fn resume(
    cc: &Arc<ClientConfig>,
    sc: &Arc<ServerConfig>,
    session: StoredSession,
    early: &[u8],
) -> (
    ClientConnection,
    ServerConnection,
    usize,
    Result<(), Error>,
    Result<(), Error>,
) {
    let mut c = ClientConnection::with_session(Arc::clone(cc), HOST, Some(session)).unwrap();
    let n = if early.is_empty() {
        0
    } else {
        c.write_early_data(early).unwrap()
    };
    let mut s = ServerConnection::new(Arc::clone(sc));
    let (rc, rs) = pump(&mut c, &mut s);
    (c, s, n, rc, rs)
}

/// 1-RTT exchange after the handshake.
fn exchange(c: &mut ClientConnection, s: &mut ServerConnection) {
    c.send(b"after").unwrap();
    let (rc, rs) = pump(c, s);
    rc.unwrap();
    rs.unwrap();
    let mut b = [0u8; 16];
    assert_eq!(s.recv(&mut b), 5);
    assert_eq!(&b[..5], b"after");
}

fn early_server(e: Env, max: u32) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let sc = e
        .server
        .with_early_data(max, Arc::new(StrikeRegister::new(1024)))
        .unwrap();
    (Arc::new(e.client), Arc::new(sc))
}

#[test]
fn early_data_accepted_once_per_ticket() {
    let ca = Ca::new("Test CA");
    let (e, _) = env(&ca);
    let (cc, sc) = early_server(e, 1000);
    let mut sessions = first(&cc, &sc);
    assert_eq!(sessions[0].max_early_data(), 1000);
    let session = sessions.remove(0);
    let replay = session.duplicate();

    let (mut c, mut s, n, rc, rs) = resume(&cc, &sc, session, b"GET /index");
    rc.unwrap();
    rs.unwrap();
    assert_eq!(n, 10);
    assert!(c.is_resumed());
    assert_eq!(c.early_data_status(), EarlyDataStatus::Accepted);
    assert_eq!(s.early_data_status(), EarlyDataStatus::Accepted);
    let mut b = [0u8; 64];
    assert_eq!(s.read_early_data(&mut b), 10);
    assert_eq!(&b[..10], b"GET /index");
    // Nothing early in the 1-RTT stream.
    assert_eq!(s.recv(&mut b), 0);
    exchange(&mut c, &mut s);
    // No more early data once the handshake is over.
    assert!(c.write_early_data(b"too late").is_err());

    // Same ticket replayed: 0-RTT refused (registry), resumption in 1-RTT.
    let (mut c, mut s, _, rc, rs) = resume(&cc, &sc, replay, b"GET /index");
    rc.unwrap();
    rs.unwrap();
    assert!(c.is_resumed());
    assert_eq!(c.early_data_status(), EarlyDataStatus::Rejected);
    assert_eq!(s.early_data_status(), EarlyDataStatus::Rejected);
    assert_eq!(s.read_early_data(&mut b), 0);
    exchange(&mut c, &mut s);
}

#[test]
fn early_data_bounded_by_ticket() {
    let ca = Ca::new("Test CA");
    let (e, _) = env(&ca);
    let (cc, sc) = early_server(e, 16);
    let session = first(&cc, &sc).remove(0);
    let (_, mut s, n, rc, rs) = resume(&cc, &sc, session, &[7u8; 40]);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(n, 16);
    let mut b = [0u8; 64];
    assert_eq!(s.read_early_data(&mut b), 16);
}

/// Server that advertises 0-RTT without accepting it on this connection
/// (`with_early_data_refused`): data skipped, refusal seen by the client, the
/// ticket stays usable for 0-RTT on a connection that accepts it.
#[test]
fn early_data_advertised_but_refused() {
    let ca = Ca::new("Test CA");
    let (e, _) = env(&ca);
    let (cc, sc) = early_server(e, 1000);
    let refusing = Arc::new(sc.as_ref().clone().with_early_data_refused());
    let mut sessions = first(&cc, &refusing);
    assert_eq!(sessions[0].max_early_data(), 1000);
    let session = sessions.remove(0);
    let again = session.duplicate();
    let (mut c, mut s, n, rc, rs) = resume(&cc, &refusing, session, b"GET /");
    rc.unwrap();
    rs.unwrap();
    assert_eq!(n, 5);
    assert!(c.is_resumed());
    assert_eq!(c.early_data_status(), EarlyDataStatus::Rejected);
    assert_eq!(s.early_data_status(), EarlyDataStatus::Rejected);
    let mut b = [0u8; 16];
    assert_eq!(s.read_early_data(&mut b), 0);
    exchange(&mut c, &mut s);
    // Refusal without a registry entry: the ticket still works.
    let (c, _, _, rc, rs) = resume(&cc, &sc, again, b"GET /");
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.early_data_status(), EarlyDataStatus::Accepted);
}

#[test]
fn early_data_not_offered_without_server_support() {
    let ca = Ca::new("Test CA");
    let (e, _) = env(&ca);
    let (cc, sc) = (Arc::new(e.client), Arc::new(e.server));
    let session = first(&cc, &sc).remove(0);
    assert_eq!(session.max_early_data(), 0);
    let mut c = ClientConnection::with_session(cc, HOST, Some(session)).unwrap();
    assert!(c.write_early_data(b"x").is_err());
    assert_eq!(c.early_data_status(), EarlyDataStatus::NotOffered);
    // Client without 0-RTT: nothing offered even if the ticket allows it.
    let (e, _) = env(&ca);
    let (cc2, sc2) = early_server(e, 100);
    let session = first(&cc2, &sc2).remove(0);
    assert_eq!(session.max_early_data(), 100);
    let base = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())))
        .with_alpn(&[b"a"])
        .unwrap();
    let mut c = ClientConnection::with_session(Arc::new(base), HOST, Some(session)).unwrap();
    assert!(c.write_early_data(b"x").is_err());
    assert_eq!(c.early_data_status(), EarlyDataStatus::NotOffered);
}

#[test]
fn rejected_early_data_is_skipped() {
    let ca = Ca::new("Test CA");
    let (e, _) = env(&ca);
    let server_without = e.server.clone();
    let (cc, sc) = early_server(e, 1000);
    let session = first(&cc, &sc).remove(0);
    // Same ticket key, no more 0-RTT: data skipped, resumption.
    let sc2 = Arc::new(server_without);
    let (mut c, mut s, n, rc, rs) = resume(&cc, &sc2, session, &[1u8; 900]);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(n, 900);
    assert!(c.is_resumed());
    assert_eq!(c.early_data_status(), EarlyDataStatus::Rejected);
    exchange(&mut c, &mut s);
}

#[test]
fn hello_retry_rejects_early_data() {
    let ca = Ca::new("Test CA");
    let (e, _) = env(&ca);
    let client = e
        .client
        .clone()
        .with_groups(
            &[NamedGroup::X25519, NamedGroup::Secp384r1],
            &[NamedGroup::X25519],
        )
        .unwrap();
    let server = e.server.clone();
    let (cc, sc) = early_server(
        Env {
            client,
            server: server.clone(),
        },
        1000,
    );
    let session = first(&cc, &sc).remove(0);
    let sc2 = Arc::new(
        server
            .with_groups(&[NamedGroup::Secp384r1])
            .unwrap()
            .with_early_data(1000, Arc::new(StrikeRegister::new(16)))
            .unwrap(),
    );
    let (mut c, mut s, _, rc, rs) = resume(&cc, &sc2, session, b"request");
    rc.unwrap();
    rs.unwrap();
    assert!(c.is_resumed());
    assert_eq!(c.key_exchange_group(), Some(NamedGroup::Secp384r1));
    assert_eq!(c.early_data_status(), EarlyDataStatus::Rejected);
    assert_eq!(s.early_data_status(), EarlyDataStatus::Rejected);
    exchange(&mut c, &mut s);
}

#[test]
fn alpn_change_rejects_early_data() {
    let ca = Ca::new("Test CA");
    let (e, _) = env(&ca);
    let server_b = e.server.clone().with_alpn(&[b"b"]).unwrap();
    let (cc, sc) = early_server(e, 1000);
    let session = first(&cc, &sc).remove(0);
    let sc2 = Arc::new(
        server_b
            .with_early_data(1000, Arc::new(StrikeRegister::new(16)))
            .unwrap(),
    );
    let (mut c, mut s, _, rc, rs) = resume(&cc, &sc2, session, b"request");
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.alpn_protocol(), Some(&b"b"[..]));
    assert_eq!(c.early_data_status(), EarlyDataStatus::Rejected);
    exchange(&mut c, &mut s);
}

static SKEW: AtomicU64 = AtomicU64::new(0);
fn skewed_clock() -> u64 {
    system_clock() + SKEW.load(Ordering::Relaxed)
}

#[test]
fn stale_ticket_age_rejects_early_data() {
    let ca = Ca::new("Test CA");
    let (e, _) = env(&ca);
    let client = e.client.clone().with_clock(skewed_clock);
    let (cc, sc) = early_server(
        Env {
            client,
            server: e.server,
        },
        1000,
    );
    let session = first(&cc, &sc).remove(0);
    // The client believes the ticket is 60 s old: outside the window.
    SKEW.store(60_000, Ordering::Relaxed);
    let (mut c, mut s, _, rc, rs) = resume(&cc, &sc, session, b"request");
    SKEW.store(0, Ordering::Relaxed);
    rc.unwrap();
    rs.unwrap();
    assert!(c.is_resumed());
    assert_eq!(c.early_data_status(), EarlyDataStatus::Rejected);
    exchange(&mut c, &mut s);
}

#[test]
fn early_data_beyond_server_limit_is_fatal() {
    let ca = Ca::new("Test CA");
    let (e, _) = env(&ca);
    let server = e.server.clone();
    let (cc, sc) = early_server(e, 100);
    let session = first(&cc, &sc).remove(0);
    // The ticket advertises 100 bytes; this server now accepts only 10.
    let sc2 = Arc::new(
        server
            .with_early_data(10, Arc::new(StrikeRegister::new(16)))
            .unwrap(),
    );
    let (_, _, n, _, rs) = resume(&cc, &sc2, session, &[3u8; 50]);
    assert_eq!(n, 50);
    assert!(matches!(
        rs,
        Err(e) if e.alert() == Some(AlertDescription::UnexpectedMessage)
    ));
}
