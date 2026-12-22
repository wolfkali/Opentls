//! Resumption and 0-RTT across a rotation of the internal ticket key
//! ([`AeadTicketer`] driven by a mock clock shared with both
//! configurations).

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::expect_used
)]

use super::{AeadTicketer, StoredSession, StrikeRegister, system_clock, ticket_key_name};
use crate::EarlyDataStatus;
use crate::client::ClientConnection;
use crate::config::{ClientConfig, ServerConfig};
use crate::server::ServerConnection;
use crate::sign::SingleCert;
use crate::test_common::{Ca, Kind, pump};
use crate::verify::WebPkiVerifier;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

const HOST: &str = "serveur.example";
/// Ticket lifetime and rotation period (s).
const LIFETIME: u32 = 3600;
/// One rotation period (ms).
const PERIOD: u64 = LIFETIME as u64 * 1000;

/// Mock clock of this module (ms since the epoch; certificates are checked
/// against it too, hence a start at the current date).
static NOW: AtomicU64 = AtomicU64::new(0);

fn clock() -> u64 {
    NOW.load(Ordering::SeqCst)
}

fn advance(ms: u64) {
    NOW.fetch_add(ms, Ordering::SeqCst);
}

struct Env {
    cc: Arc<ClientConfig>,
    sc: Arc<ServerConfig>,
    ticketer: Arc<AeadTicketer>,
}

fn env(ca: &Ca) -> Env {
    let cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let ticketer = Arc::new(AeadTicketer::with_clock(LIFETIME, clock).unwrap());
    let cc = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())))
        .with_early_data()
        .with_clock(clock);
    let sc = ServerConfig::new(Arc::new(SingleCert(cert)))
        .with_session_tickets(ticketer.clone(), 2)
        .unwrap()
        .with_early_data(1000, Arc::new(StrikeRegister::new(64)))
        .unwrap()
        .with_clock(clock);
    Env {
        cc: Arc::new(cc),
        sc: Arc::new(sc),
        ticketer,
    }
}

/// Handshake (resumption if `session`) with `early` as 0-RTT data, then a
/// server write so that the tickets reach the client; returns the
/// connections and the new tickets.
fn connect(
    e: &Env,
    session: Option<StoredSession>,
    early: &[u8],
) -> (ClientConnection, ServerConnection, Vec<StoredSession>) {
    let mut c = ClientConnection::with_session(Arc::clone(&e.cc), HOST, session).unwrap();
    if !early.is_empty() {
        assert_eq!(c.write_early_data(early).unwrap(), early.len());
    }
    let mut s = ServerConnection::new(Arc::clone(&e.sc));
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    s.send(b"x").unwrap();
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.is_resumed(), s.is_resumed());
    let sessions = c.take_sessions();
    (c, s, sessions)
}

fn key_of(s: &StoredSession) -> [u8; 16] {
    ticket_key_name(&s.ticket).unwrap()
}

#[test]
fn resumption_and_early_data_across_rotation() {
    NOW.store(system_clock(), Ordering::SeqCst);
    let ca = Ca::new("Test CA");
    let e = env(&ca);
    let k0 = e.ticketer.current_key_name();

    // Tickets issued under k0 just before the rotation is due.
    advance(PERIOD - 1000);
    let (c, _, mut old) = connect(&e, None, b"");
    assert!(!c.is_resumed());
    assert_eq!(old.len(), 2);
    assert!(old.iter().all(|s| key_of(s) == k0));
    let replay = old[1].duplicate();

    // Rotation: the next full handshake issues tickets under a new key.
    advance(2000);
    let (_, _, new) = connect(&e, None, b"");
    let k1 = e.ticketer.current_key_name();
    assert_ne!(k0, k1);
    assert!(new.iter().all(|s| key_of(s) == k1));

    // A k0 ticket still resumes during the grace period, with 0-RTT, and
    // its replacement tickets are sealed under k1.
    let (c, mut s, renewed) = connect(&e, Some(old.remove(1)), b"GET /");
    assert!(c.is_resumed());
    assert_eq!(s.early_data_status(), EarlyDataStatus::Accepted);
    let mut b = [0u8; 16];
    assert_eq!(s.read_early_data(&mut b), 5);
    assert_eq!(&b[..5], b"GET /");
    assert!(!renewed.is_empty());
    assert!(renewed.iter().all(|s| key_of(s) == k1));

    // The same k0 ticket replayed after the rotation: 0-RTT refused
    // (single use), resumption in 1-RTT.
    let (c, s, _) = connect(&e, Some(replay), b"GET /");
    assert!(c.is_resumed());
    assert_eq!(s.early_data_status(), EarlyDataStatus::Rejected);
    assert_eq!(c.early_data_status(), EarlyDataStatus::Rejected);

    // k1 tickets resume too.
    let (c, _, _) = connect(&e, Some(renewed.into_iter().next().unwrap()), b"");
    assert!(c.is_resumed());

    // A ticket of another server (its own internal keys): full handshake.
    let other = env(&ca);
    let (_, _, mut foreign) = connect(&other, None, b"");
    let (c, s, _) = connect(&e, Some(foreign.remove(0)), b"");
    assert!(!c.is_resumed() && !s.is_resumed());

    // k1 keeps opening for one period after it retires (it sealed
    // tickets until then), then leaves the ring: its tickets are no longer
    // recognised by the server-side lookup (their age has expired too, so
    // the client would not even offer them).
    let k1_ticket = new.into_iter().next().unwrap();
    advance(PERIOD + 1);
    let _ = connect(&e, None, b"");
    let k2 = e.ticketer.current_key_name();
    assert!(k2 != k1 && k2 != k0);
    assert!(super::Ticketer::decrypt(e.ticketer.as_ref(), &k1_ticket.ticket).is_some());
    advance(PERIOD + 1);
    let _ = connect(&e, None, b"");
    assert!(e.ticketer.current_key_name() != k2);
    assert!(super::Ticketer::decrypt(e.ticketer.as_ref(), &k1_ticket.ticket).is_none());
}
