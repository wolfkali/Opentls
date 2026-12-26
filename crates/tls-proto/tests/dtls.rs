//! DTLS 1.3 (RFC 9147, decisions.md §1.20) in memory, simulated clock:
//! handshake with and without a *cookie*, fragmentation (ML-DSA
//! certificate), losses and retransmissions, reordering, ticket
//! resumption, record replay and tampering, `KeyUpdate`, closure.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

mod common;

use common::{Ca, Kind};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tls_proto::config::{ClientConfig, ServerConfig};
use tls_proto::dtls::{DtlsConfig, DtlsConnection, DtlsState};
use tls_proto::sign::SingleCert;
use tls_proto::ticket::{AeadTicketer, StoredSession};
use tls_proto::verify::WebPkiVerifier;

const HOST: &str = "serveur.example";

fn configs(ca: &Ca, kind: Kind) -> (Arc<ClientConfig>, ServerConfig) {
    let cert = ca.certified(kind, &format!("DNS:{HOST}"), "serverAuth");
    let client = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())))
        .with_alpn(&[b"coap"])
        .unwrap();
    let server = ServerConfig::new(Arc::new(SingleCert(cert)))
        .with_alpn(&[b"coap"])
        .unwrap();
    (Arc::new(client), server)
}

type Filter = Box<dyn FnMut(usize, &[u8]) -> bool>;

struct Net {
    c: DtlsConnection,
    s: DtlsConnection,
    now: Instant,
    /// Client datagrams to drop (sequence index, content).
    drop_c: Filter,
    /// Server datagrams to drop.
    drop_s: Filter,
    nc: usize,
    ns: usize,
    /// Reverse the order of the datagrams in each burst.
    reorder: bool,
    /// Largest datagram allowed (the configured MTU).
    mtu: usize,
}

impl Net {
    fn new(
        cc: Arc<ClientConfig>,
        sc: ServerConfig,
        dtls: DtlsConfig,
        session: Option<StoredSession>,
    ) -> Self {
        let now = Instant::now();
        let mtu = dtls.mtu;
        let c = DtlsConnection::client(cc, HOST, dtls.clone(), session, now).unwrap();
        let s = DtlsConnection::server(Arc::new(sc), dtls, now).unwrap();
        Self {
            c,
            s,
            now,
            drop_c: Box::new(|_, _| false),
            drop_s: Box::new(|_, _| false),
            nc: 0,
            ns: 0,
            reorder: false,
            mtu,
        }
    }

    fn exchange(&mut self) -> bool {
        let mut any = false;
        let mut buf = Vec::new();
        for _ in 0..1000 {
            let mut batch = Vec::new();
            while let Some(n) = self.c.poll_transmit(self.now, &mut buf) {
                assert!(n <= self.mtu);
                self.nc += 1;
                if !(self.drop_c)(self.nc, &buf) {
                    batch.push(buf.clone());
                }
            }
            if self.reorder {
                batch.reverse();
            }
            let moved_c = !batch.is_empty();
            for d in batch {
                self.s.recv(self.now, &d);
            }
            let mut batch = Vec::new();
            while let Some(n) = self.s.poll_transmit(self.now, &mut buf) {
                assert!(n <= self.mtu);
                self.ns += 1;
                if !(self.drop_s)(self.ns, &buf) {
                    batch.push(buf.clone());
                }
            }
            if self.reorder {
                batch.reverse();
            }
            let moved_s = !batch.is_empty();
            for d in batch {
                self.c.recv(self.now, &d);
            }
            if !moved_c && !moved_s {
                break;
            }
            any = true;
        }
        any
    }

    fn tick(&mut self) -> bool {
        let t = [self.c.timeout(), self.s.timeout()]
            .into_iter()
            .flatten()
            .min();
        let Some(t) = t else { return false };
        self.now = self.now.max(t);
        self.c.handle_timeout(self.now);
        self.s.handle_timeout(self.now);
        true
    }

    fn run_until(&mut self, mut done: impl FnMut(&mut Self) -> bool) {
        for _ in 0..200 {
            self.exchange();
            if done(self) {
                return;
            }
            if !self.tick() {
                break;
            }
        }
        assert!(
            done(self),
            "condition not reached: client {:?} {:?}, server {:?} {:?}",
            self.c.state(),
            self.c.error(),
            self.s.state(),
            self.s.error()
        );
    }

    fn connect(&mut self) {
        self.run_until(|n| n.c.is_established() && n.s.is_established());
    }

    /// Application datagram round trip.
    fn ping(&mut self, msg: &[u8]) {
        self.c.send(msg).unwrap();
        self.exchange();
        assert_eq!(self.s.recv_datagram().as_deref(), Some(msg));
        self.s.send(b"pong").unwrap();
        self.exchange();
        assert_eq!(self.c.recv_datagram().as_deref(), Some(&b"pong"[..]));
    }
}

/// `hello_accepted`: false after the first `ClientHello` (cookie requested
/// by `HelloRetryRequest`), true after the second.
#[test]
fn dtls13_hello_accepted_after_cookie() {
    let ca = Ca::new("DTLS CA");
    let (cc, sc) = configs(&ca, Kind::P256);
    let now = Instant::now();
    let mut c = DtlsConnection::client(cc, HOST, DtlsConfig::default(), None, now).unwrap();
    let mut s = DtlsConnection::server(Arc::new(sc), DtlsConfig::default(), now).unwrap();
    let mut buf = Vec::new();
    while c.poll_transmit(now, &mut buf).is_some() {
        s.recv(now, &buf);
    }
    assert!(!s.hello_accepted());
    while s.poll_transmit(now, &mut buf).is_some() {
        c.recv(now, &buf);
    }
    while c.poll_transmit(now, &mut buf).is_some() {
        s.recv(now, &buf);
    }
    assert!(s.hello_accepted());
}

#[test]
fn dtls13_handshake_and_data() {
    let ca = Ca::new("DTLS CA");
    for cookie in [true, false] {
        let (cc, sc) = configs(&ca, Kind::P256);
        let mut n = Net::new(
            cc,
            sc,
            DtlsConfig {
                cookie,
                ..DtlsConfig::default()
            },
            None,
        );
        n.connect();
        assert_eq!(n.c.alpn_protocol(), Some(&b"coap"[..]));
        assert_eq!(n.s.server_name(), Some(HOST));
        assert!(!n.c.peer_certificates().is_empty());
        n.ping(b"first datagram");
        // Identical exporter on both sides.
        let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
        n.c.export_keying_material(b"EXPORTER-test", None, &mut a)
            .unwrap();
        n.s.export_keying_material(b"EXPORTER-test", None, &mut b)
            .unwrap();
        assert_eq!(a, b);
        // Closure.
        n.c.close();
        n.exchange();
        assert!(n.c.is_closed());
        assert!(n.s.peer_has_closed());
        assert_eq!(n.s.state(), DtlsState::Closed);
    }
}

#[test]
fn dtls13_fragmentation_and_losses() {
    let ca = Ca::new("DTLS CA");
    // ML-DSA-65 certificate: the server's first flight well beyond one
    // datagram; losses in both directions, timer-driven retransmissions.
    let (cc, sc) = configs(&ca, Kind::MlDsa65);
    let mut n = Net::new(cc, sc, DtlsConfig::default(), None);
    n.drop_c = Box::new(|i, _| i == 2 || i == 4);
    n.drop_s = Box::new(|i, _| i == 2 || i == 5 || i == 6);
    n.connect();
    n.ping(b"after losses");
    // Loss of the client's last flight (Finished): retransmitted until the ACK.
    let (cc, sc) = configs(&ca, Kind::P256);
    let mut n = Net::new(
        cc,
        sc,
        DtlsConfig {
            cookie: false,
            ..DtlsConfig::default()
        },
        None,
    );
    let mut lost = false;
    n.drop_c = Box::new(move |i, _| {
        // 1 : ClientHello ; 2 : Finished.
        if i == 2 && !lost {
            lost = true;
            return true;
        }
        false
    });
    n.connect();
    n.ping(b"finished retransmitted");
}

/// Experimental HQC groups (decisions.md §1.36) in DTLS 1.3: the
/// multi-kilobyte shares are fragmented over many datagrams, with losses;
/// `HelloRetryRequest` from a classical share.
#[test]
fn dtls13_experimental_hqc_groups() {
    use tls_proto::kx::NamedGroup;
    let ca = Ca::new("DTLS CA");
    let build = |groups: &[NamedGroup], shares: &[NamedGroup], server: &[NamedGroup]| {
        let cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
        let client = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())))
            .with_groups(groups, shares)
            .unwrap();
        let server = ServerConfig::new(Arc::new(SingleCert(cert)))
            .with_groups(server)
            .unwrap();
        (Arc::new(client), server)
    };
    for g in [
        NamedGroup::HqcKem128,
        NamedGroup::HqcKem192X25519,
        NamedGroup::HqcKem256MlKem1024X448,
    ] {
        let (cc, sc) = build(&[g], &[g], &[g]);
        let mut n = Net::new(cc, sc, DtlsConfig::default(), None);
        n.drop_c = Box::new(|i, _| i == 3 || i == 7);
        n.drop_s = Box::new(|i, _| i == 4);
        n.connect();
        assert_eq!(n.c.key_exchange_group(), Some(g));
        n.ping(b"hqc");
        let (cc, sc) = build(&[NamedGroup::X25519, g], &[NamedGroup::X25519], &[g]);
        let mut n = Net::new(cc, sc, DtlsConfig::default(), None);
        n.connect();
        assert_eq!(n.c.key_exchange_group(), Some(g), "HRR {g:?}");
        n.ping(b"hqc after HRR");
    }
}

/// MTU above 1200: the server packs `ServerHello` and the records it
/// protects at epoch 2 (`EncryptedExtensions`, `Certificate`...) into one
/// datagram, and the client its `Finished` (epoch 2) with application data
/// (epoch 3). Records within a datagram are processed in order, each one
/// once the keys installed by the previous ones are available (RFC 9147
/// §4.1, §4.2.1): the handshake completes, and the data arrives, without
/// any retransmission timer firing.
#[test]
fn dtls_large_mtu_completes_without_timer() {
    let ca = Ca::new("DTLS CA");
    for (version, cookie) in [
        (tls_proto::dtls::DtlsVersion::Dtls13, false),
        (tls_proto::dtls::DtlsVersion::Dtls13, true),
        (tls_proto::dtls::DtlsVersion::Dtls12, false),
        (tls_proto::dtls::DtlsVersion::Dtls12, true),
    ] {
        let (cc, sc) = if version == tls_proto::dtls::DtlsVersion::Dtls12 {
            configs12(&ca)
        } else {
            configs(&ca, Kind::P256)
        };
        for mtu in [1400, 4000] {
            let dtls = DtlsConfig {
                version,
                cookie,
                mtu,
                ..DtlsConfig::default()
            };
            let mut n = Net::new(Arc::clone(&cc), sc.clone(), dtls, None);
            n.exchange();
            assert!(
                n.c.is_established() && n.s.is_established(),
                "{version:?} cookie {cookie} MTU {mtu}: client {:?} {:?}, server {:?} {:?}",
                n.c.state(),
                n.c.error(),
                n.s.state(),
                n.s.error()
            );
            n.ping(b"large MTU");
        }
    }
}

/// The client's `Finished` and its first application record in the same
/// datagram: the server installs the epoch 3 keys and completes the
/// handshake before the data record, which is delivered, not dropped.
#[test]
fn dtls13_finished_and_data_in_one_datagram() {
    let ca = Ca::new("DTLS CA");
    let (cc, sc) = configs(&ca, Kind::P256);
    let dtls = DtlsConfig {
        cookie: false,
        mtu: 1400,
        ..DtlsConfig::default()
    };
    let now = Instant::now();
    let mut c = DtlsConnection::client(cc, HOST, dtls.clone(), None, now).unwrap();
    let mut s = DtlsConnection::server(Arc::new(sc), dtls, now).unwrap();
    let mut buf = Vec::new();
    while c.poll_transmit(now, &mut buf).is_some() {
        s.recv(now, &buf);
    }
    while s.poll_transmit(now, &mut buf).is_some() {
        c.recv(now, &buf);
    }
    assert!(c.is_established());
    c.send(b"early 1-RTT data").unwrap();
    let mut datagram = Vec::new();
    while c.poll_transmit(now, &mut buf).is_some() {
        datagram.extend_from_slice(&buf);
    }
    s.recv(now, &datagram);
    assert!(s.is_established(), "{:?}", s.error());
    assert_eq!(s.recv_datagram().as_deref(), Some(&b"early 1-RTT data"[..]));
}

/// The server's datagrams delivered in reverse order (protected records
/// before the `ServerHello` that installs their keys): the client buffers
/// them, bounded, and processes them once the keys are available, so the
/// handshake completes without a retransmission timer.
#[test]
fn dtls13_future_epoch_records_buffered() {
    let ca = Ca::new("DTLS CA");
    let (cc, sc) = configs(&ca, Kind::MlDsa65);
    let dtls = DtlsConfig {
        cookie: false,
        ..DtlsConfig::default()
    };
    let mut n = Net::new(cc, sc, dtls, None);
    n.reorder = true;
    n.exchange();
    assert!(
        n.c.is_established() && n.s.is_established(),
        "client {:?} {:?}, server {:?} {:?}",
        n.c.state(),
        n.c.error(),
        n.s.state(),
        n.s.error()
    );
    n.reorder = false;
    n.ping(b"reordered");
}

#[test]
fn dtls13_reordering() {
    let ca = Ca::new("DTLS CA");
    let (cc, sc) = configs(&ca, Kind::MlDsa65);
    let mut n = Net::new(cc, sc, DtlsConfig::default(), None);
    n.reorder = true;
    n.connect();
    n.reorder = false;
    n.ping(b"out of order");
}

#[test]
fn dtls13_resumption() {
    let ca = Ca::new("DTLS CA");
    let (cc, sc) = configs(&ca, Kind::Ed25519);
    let sc = sc
        .with_session_tickets(Arc::new(AeadTicketer::new(600).unwrap()), 1)
        .unwrap();
    let mut n = Net::new(Arc::clone(&cc), sc.clone(), DtlsConfig::default(), None);
    n.connect();
    let mut sessions = Vec::new();
    n.run_until(|n| {
        sessions.extend(n.c.take_sessions());
        !sessions.is_empty()
    });
    let mut n = Net::new(cc, sc, DtlsConfig::default(), sessions.pop());
    n.connect();
    assert!(n.c.is_resumed());
    n.ping(b"resumption");
}

#[test]
fn dtls13_replay_and_tampering() {
    let ca = Ca::new("DTLS CA");
    let (cc, sc) = configs(&ca, Kind::P256);
    let mut n = Net::new(cc, sc, DtlsConfig::default(), None);
    n.connect();
    n.c.send(b"once").unwrap();
    let mut d = Vec::new();
    n.c.poll_transmit(n.now, &mut d).unwrap();
    // Replay: delivered only once.
    n.s.recv(n.now, &d);
    n.s.recv(n.now, &d);
    assert_eq!(n.s.recv_datagram().as_deref(), Some(&b"once"[..]));
    assert!(n.s.recv_datagram().is_none());
    // Tampering: ignored, the connection carries on.
    n.c.send(b"tampered").unwrap();
    n.c.poll_transmit(n.now, &mut d).unwrap();
    let last = d.len() - 1;
    d[last] ^= 1;
    n.s.recv(n.now, &d);
    assert!(n.s.recv_datagram().is_none());
    assert!(n.s.is_established());
    // Random datagrams: no panic.
    for i in 0..200u32 {
        let junk: Vec<u8> = (0..(i % 97)).map(|j| (j * 31 + i) as u8).collect();
        n.s.recv(n.now, &junk);
        n.c.recv(n.now, &junk);
    }
    n.ping(b"still alive");
}

#[test]
fn dtls13_key_update() {
    let ca = Ca::new("DTLS CA");
    let (cc, sc) = configs(&ca, Kind::P256);
    let mut n = Net::new(cc, sc, DtlsConfig::default(), None);
    n.connect();
    n.ping(b"before");
    assert_eq!((n.c.write_epoch(), n.s.write_epoch()), (3, 3));
    // A datagram from epoch 3 held back, delivered after the update.
    n.c.send(b"late").unwrap();
    let mut late = Vec::new();
    n.c.poll_transmit(n.now, &mut late).unwrap();
    // Client KeyUpdate with a response requested: both move to 4.
    n.c.key_update(true).unwrap();
    assert!(
        n.c.key_update(false).is_err(),
        "only one KeyUpdate in progress"
    );
    n.run_until(|n| n.c.write_epoch() == 4 && n.s.write_epoch() == 4);
    n.ping(b"after");
    n.s.recv(n.now, &late);
    assert_eq!(n.s.recv_datagram().as_deref(), Some(&b"late"[..]));
    // KeyUpdate and ACK lost: timer-driven retransmission.
    let mut lost = 0;
    n.drop_s = Box::new(move |_, _| {
        lost += 1;
        lost == 1
    });
    n.s.key_update(false).unwrap();
    n.run_until(|n| n.s.write_epoch() == 5);
    assert_eq!(n.c.write_epoch(), 4);
    n.ping(b"again");
    // Several updates in a row; epoch 3 is then forgotten.
    for i in 0..4u16 {
        n.c.key_update(false).unwrap();
        n.run_until(|n| n.c.write_epoch() == 5 + i);
        n.ping(b"rotation");
    }
    n.s.recv(n.now, &late);
    assert_eq!(n.s.recv_datagram(), None);
    assert!(n.c.is_established() && n.s.is_established());
}

#[test]
fn dtls13_refusals() {
    let ca = Ca::new("DTLS CA");
    // TLS 1.2 enabled: refused in DTLS 1.3.
    let cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let sc = ServerConfig::new(Arc::new(SingleCert(cert)))
        .with_protocol_versions(&[
            tls_proto::suites::ProtocolVersion::Tls13,
            tls_proto::suites::ProtocolVersion::Tls12,
        ])
        .unwrap();
    assert!(DtlsConnection::server(Arc::new(sc), DtlsConfig::default(), Instant::now()).is_err());
    // Wrong name: failure on the client side, alert to the server.
    let (cc, sc) = configs(&ca, Kind::P256);
    let now = Instant::now();
    let mut c =
        DtlsConnection::client(cc, "autre.example", DtlsConfig::default(), None, now).unwrap();
    let mut s = DtlsConnection::server(Arc::new(sc), DtlsConfig::default(), now).unwrap();
    let mut buf = Vec::new();
    for _ in 0..10 {
        while c.poll_transmit(now, &mut buf).is_some() {
            s.recv(now, &buf);
        }
        while s.poll_transmit(now, &mut buf).is_some() {
            c.recv(now, &buf);
        }
    }
    assert!(c.is_closed() && c.error().is_some());
    assert!(s.is_closed());
    // Handshake timeout exceeded with no response.
    let (cc, _) = configs(&ca, Kind::P256);
    let mut c = DtlsConnection::client(cc, HOST, DtlsConfig::default(), None, now).unwrap();
    let mut t = now;
    while let Some(d) = c.timeout() {
        t = d;
        c.handle_timeout(t);
        while c.poll_transmit(t, &mut buf).is_some() {}
    }
    assert!(c.is_closed());
    assert!(t.duration_since(now) >= Duration::from_secs(59));
}

fn configs12(ca: &Ca) -> (Arc<ClientConfig>, ServerConfig) {
    use tls_proto::suites::ProtocolVersion;
    let cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let client = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())))
        .with_protocol_versions(&[ProtocolVersion::Tls12])
        .unwrap();
    let server = ServerConfig::new(Arc::new(SingleCert(cert)))
        .with_protocol_versions(&[ProtocolVersion::Tls12])
        .unwrap();
    (Arc::new(client), server)
}

fn v12(cookie: bool) -> DtlsConfig {
    DtlsConfig {
        version: tls_proto::dtls::DtlsVersion::Dtls12,
        cookie,
        ..DtlsConfig::default()
    }
}

#[test]
fn dtls12_handshake_cookie_and_data() {
    let ca = Ca::new("DTLS CA");
    for cookie in [true, false] {
        let (cc, sc) = configs12(&ca);
        let mut n = Net::new(cc, sc, v12(cookie), None);
        assert!(!n.s.hello_accepted());
        n.connect();
        assert!(n.s.hello_accepted() && !n.c.hello_accepted());
        assert_eq!(
            n.c.cipher_suite().map(|s| s.version()),
            Some(tls_proto::suites::ProtocolVersion::Tls12)
        );
        n.ping(b"dtls 1.2");
        let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
        n.c.export_keying_material(b"EXPORTER-test", None, &mut a)
            .unwrap();
        n.s.export_keying_material(b"EXPORTER-test", None, &mut b)
            .unwrap();
        assert_eq!(a, b);
        n.c.close();
        n.exchange();
        assert!(n.s.peer_has_closed());
    }
}

#[test]
fn dtls12_losses_and_resumption() {
    let ca = Ca::new("DTLS CA");
    let (cc, sc) = configs12(&ca);
    let sc = sc
        .with_session_tickets(Arc::new(AeadTicketer::new(600).unwrap()), 1)
        .unwrap();
    // Losses: HelloVerifyRequest, server flight, last server flight.
    let mut n = Net::new(Arc::clone(&cc), sc.clone(), v12(true), None);
    n.drop_s = Box::new(|i, _| i == 1 || i == 3);
    n.drop_c = Box::new(|i, _| i == 3);
    n.connect();
    n.ping(b"after losses");
    let mut sessions = n.c.take_sessions();
    assert!(!sessions.is_empty());
    // Abbreviated resumption (the client sends the last flight), with losses.
    let mut n = Net::new(cc, sc, v12(true), sessions.pop());
    n.drop_c = Box::new(|i, _| i == 3);
    n.connect();
    assert!(n.c.is_resumed());
    n.ping(b"resumption");
}

#[test]
fn dtls12_has_no_key_update() {
    let ca = Ca::new("DTLS 1.2 CA");
    let (cc, sc) = configs12(&ca);
    let mut n = Net::new(cc, sc, v12(true), None);
    n.connect();
    assert!(n.c.key_update(false).is_err());
}

#[test]
fn dtls12_requires_tls12_only() {
    let ca = Ca::new("DTLS CA");
    let (cc, _) = configs(&ca, Kind::P256);
    assert!(DtlsConnection::client(cc, HOST, v12(true), None, Instant::now()).is_err());
}

/// Verifier that suspends the handshake (verification done by the
/// caller, like `libssl`).
struct Deferred;

impl tls_proto::verify::ServerCertVerifier for Deferred {
    fn verify_server_cert(
        &self,
        _: &[u8],
        _: &[&[u8]],
        _: &str,
        _: Option<&[u8]>,
    ) -> Result<tls_proto::step::Step<()>, tls_proto::Error> {
        Ok(tls_proto::step::Step::Deferred)
    }
}

/// Deferred verification in DTLS 1.3 and 1.2: the handshake waits for
/// `complete_operation`, then completes; a refusal is fatal.
#[test]
fn deferred_verification() {
    use tls_proto::step::{Completion, PendingOperation};
    let ca = Ca::new("DTLS CA");
    for (v12, accept) in [(false, true), (true, true), (false, false)] {
        let (_, sc) = if v12 {
            configs12(&ca)
        } else {
            configs(&ca, Kind::P256)
        };
        let mut cc = ClientConfig::new(Arc::new(Deferred));
        cc = if v12 {
            cc.with_protocol_versions(&[tls_proto::suites::ProtocolVersion::Tls12])
                .unwrap()
        } else {
            cc.with_alpn(&[b"coap"]).unwrap()
        };
        let dtls = if v12 {
            v12_config()
        } else {
            DtlsConfig::default()
        };
        let mut n = Net::new(Arc::new(cc), sc, dtls, None);
        for _ in 0..20 {
            n.exchange();
            if n.c.pending_operation().is_some() {
                break;
            }
        }
        assert!(matches!(
            n.c.pending_operation(),
            Some(PendingOperation::VerifyServerCertificate { .. })
        ));
        let verdict = if accept {
            Ok(())
        } else {
            Err(tls_proto::Error::protocol(
                tls_proto::alert::AlertDescription::BadCertificate,
                "refused",
            ))
        };
        let r = n.c.complete_operation(n.now, Completion::Verified(verdict));
        assert_eq!(r.is_ok(), accept);
        if accept {
            n.connect();
            n.ping(b"verified");
        } else {
            n.exchange();
            assert!(n.c.error().is_some());
            assert!(!n.s.is_established());
        }
    }
}

fn v12_config() -> DtlsConfig {
    v12(true)
}

/// Version read from the client's first datagram.
#[test]
fn client_hello_version_is_read() {
    use tls_proto::dtls::{DtlsVersion, client_hello_version};
    let ca = Ca::new("DTLS CA");
    let now = Instant::now();
    let mut buf = Vec::new();
    let (cc, _) = configs(&ca, Kind::P256);
    let mut c = DtlsConnection::client(cc, HOST, DtlsConfig::default(), None, now).unwrap();
    c.poll_transmit(now, &mut buf).unwrap();
    assert_eq!(client_hello_version(&buf), Some(DtlsVersion::Dtls13));
    let (cc, _) = configs12(&ca);
    let mut c = DtlsConnection::client(cc, HOST, v12(true), None, now).unwrap();
    c.poll_transmit(now, &mut buf).unwrap();
    assert_eq!(client_hello_version(&buf), Some(DtlsVersion::Dtls12));
    assert_eq!(c.version(), DtlsVersion::Dtls12);
    assert_eq!(client_hello_version(b"\x17\xfe\xfd"), None);
    assert_eq!(client_hello_version(&buf[..20]), None);
    // ClientHello (or a fragment of one) at epoch 0, nothing else.
    use tls_proto::dtls::is_client_hello;
    assert!(is_client_hello(&buf));
    assert!(!is_client_hello(&buf[..20])); // truncated record
    assert!(!is_client_hello(&buf[..13]));
    assert!(!is_client_hello(b"\x17\xfe\xfd"));
    assert!(!is_client_hello(&[0u8; 64]));
    let mut other = buf.clone();
    other[13] = 2; // ServerHello
    assert!(!is_client_hello(&other));
    let mut epoch1 = buf.clone();
    epoch1[4] = 1;
    assert!(!is_client_hello(&epoch1));
    // First fragment: message number 0 and the client random.
    use tls_proto::dtls::client_hello_start;
    let (seq, random) = client_hello_start(&buf).unwrap();
    assert_eq!(seq, 0);
    assert_eq!(&random[..], &buf[27..59]);
    assert_eq!(client_hello_start(&other), None);
    assert_eq!(client_hello_start(&epoch1), None);
    assert_eq!(client_hello_start(&buf[..20]), None);
}

/// Plaintext (epoch 0) alert or ACK forged after the key change: ignored,
/// the connection stays established (RFC 9147 §4.5.2).
#[test]
fn plaintext_alert_after_handshake_is_ignored() {
    let ca = Ca::new("DTLS CA");
    for (dtls, (cc, sc)) in [
        (DtlsConfig::default(), configs(&ca, Kind::P256)),
        (v12(true), configs12(&ca)),
    ] {
        let mut n = Net::new(cc, sc, dtls, None);
        n.connect();
        for (typ, body) in [(21u8, [2u8, 40]), (21, [1, 0]), (26, [0, 0])] {
            for seq in [0u8, 7, 200] {
                let mut rec = vec![typ, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, seq, 0, 2];
                rec.extend_from_slice(&body);
                n.c.recv(n.now, &rec);
                n.s.recv(n.now, &rec);
            }
        }
        assert!(n.c.is_established() && n.s.is_established());
        assert!(!n.c.peer_has_closed() && !n.s.peer_has_closed());
        n.ping(b"still alive");
    }
}

/// DTLS 1.2 server-wide *cookie* key: the `HelloVerifyRequest` comes from
/// one connection object, the `ClientHello` with the *cookie* is accepted
/// by a fresh one (stateless `DTLSv1_listen`), only from the same peer
/// context; without a shared key, the fresh object asks again.
#[test]
fn dtls12_shared_cookie_key_is_stateless() {
    use tls_proto::dtls::DtlsCookieKey;
    let ca = Ca::new("DTLS CA");
    let (cc, sc) = configs12(&ca);
    let sc = Arc::new(sc);
    let key = Arc::new(DtlsCookieKey::generate().unwrap());
    assert_eq!(format!("{key:?}"), "DtlsCookieKey(..)");
    let shared = DtlsConfig {
        cookie_key: Some(key),
        ..v12(true)
    };
    let now = Instant::now();
    for (cfg, ctx2, accepted) in [
        (shared.clone(), &b"192.0.2.1:4433"[..], true),
        (shared, &b"192.0.2.9:4433"[..], false),
        (v12(true), &b"192.0.2.1:4433"[..], false),
    ] {
        let mut c = DtlsConnection::client(Arc::clone(&cc), HOST, v12(true), None, now).unwrap();
        let mut s1 = DtlsConnection::server(Arc::clone(&sc), cfg.clone(), now).unwrap();
        s1.set_cookie_context(b"192.0.2.1:4433").unwrap();
        let mut buf = Vec::new();
        while c.poll_transmit(now, &mut buf).is_some() {
            s1.recv(now, &buf);
        }
        assert!(!s1.hello_accepted());
        while s1.poll_transmit(now, &mut buf).is_some() {
            c.recv(now, &buf);
        }
        // Second ClientHello (with the cookie) to a fresh object.
        let mut s2 = DtlsConnection::server(Arc::clone(&sc), cfg, now).unwrap();
        s2.set_cookie_context(ctx2).unwrap();
        while c.poll_transmit(now, &mut buf).is_some() {
            s2.recv(now, &buf);
        }
        assert_eq!(s2.hello_accepted(), accepted);
    }
    // Context too long refused.
    let mut s = DtlsConnection::server(sc, v12(true), now).unwrap();
    assert!(s.set_cookie_context(&[0; 65]).is_err());
}

/// Tickets sent as the handshake completes do not replace the explicit ACK
/// of the client's final flight (RFC 9147 §7.1): no retransmission timer is
/// left on the client and a `KeyUpdate` can follow at once.
#[test]
fn dtls13_final_flight_acked_alongside_tickets() {
    let ca = Ca::new("DTLS CA");
    let (cc, sc) = configs(&ca, Kind::P256);
    let sc = sc
        .with_session_tickets(Arc::new(AeadTicketer::new(600).unwrap()), 2)
        .unwrap();
    let mut n = Net::new(cc, sc, DtlsConfig::default(), None);
    let start = n.now;
    n.exchange();
    assert!(n.c.is_established() && n.s.is_established());
    assert_eq!(n.now, start, "no timer needed");
    assert!(n.c.timeout().is_none(), "client final flight acknowledged");
    assert!(n.s.timeout().is_none(), "tickets acknowledged");
    n.c.key_update(false).unwrap();
    n.exchange();
    assert_eq!(n.c.write_epoch(), 4);
    assert!(!n.c.take_sessions().is_empty());
    n.ping(b"after tickets");
}
