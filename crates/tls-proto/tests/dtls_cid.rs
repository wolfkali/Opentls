//! DTLS connection IDs (RFC 9146 for DTLS 1.2, RFC 9147 §9 for DTLS 1.3;
//! decisions.md §1.35) in memory: negotiation with CIDs of various and
//! asymmetric lengths, record layout, tampered CID, CID not negotiated,
//! `NewConnectionId` / `RequestConnectionId`, routing by CID.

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
use tls_proto::alert::AlertDescription;
use tls_proto::config::{ClientConfig, ServerConfig};
use tls_proto::dtls::{CidUsage, DtlsConfig, DtlsConnection, DtlsVersion, datagram_connection_id};
use tls_proto::sign::SingleCert;
use tls_proto::suites::ProtocolVersion;
use tls_proto::verify::WebPkiVerifier;

const HOST: &str = "serveur.example";

fn configs(ca: &Ca, v12: bool) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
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
    (Arc::new(client), Arc::new(server))
}

fn dtls(v12: bool, cid: Option<&[u8]>) -> DtlsConfig {
    DtlsConfig {
        version: if v12 {
            DtlsVersion::Dtls12
        } else {
            DtlsVersion::Dtls13
        },
        connection_id: cid.map(<[u8]>::to_vec),
        ..DtlsConfig::default()
    }
}

/// CID of `len` bytes, distinct per `tag`.
fn cid(tag: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| tag ^ (i as u8).wrapping_mul(7)).collect()
}

struct Net {
    c: DtlsConnection,
    s: DtlsConnection,
    now: Instant,
    /// Client datagrams, after an optional rewrite (`None`: dropped).
    tamper_c: Box<dyn FnMut(Vec<u8>) -> Option<Vec<u8>>>,
    /// Client datagrams delivered.
    log_c: Vec<Vec<u8>>,
    /// Server datagrams delivered.
    log_s: Vec<Vec<u8>>,
}

impl Net {
    fn new(v12: bool, c_cid: Option<&[u8]>, s_cid: Option<&[u8]>) -> Self {
        let ca = Ca::new("DTLS CID CA");
        let (cc, sc) = configs(&ca, v12);
        let now = Instant::now();
        let c = DtlsConnection::client(cc, HOST, dtls(v12, c_cid), None, now).unwrap();
        let s = DtlsConnection::server(sc, dtls(v12, s_cid), now).unwrap();
        Self {
            c,
            s,
            now,
            tamper_c: Box::new(Some),
            log_c: Vec::new(),
            log_s: Vec::new(),
        }
    }

    fn exchange(&mut self) {
        let mut buf = Vec::new();
        for _ in 0..100 {
            let mut moved = false;
            while self.c.poll_transmit(self.now, &mut buf).is_some() {
                moved = true;
                if let Some(d) = (self.tamper_c)(buf.clone()) {
                    self.s.recv(self.now, &d);
                    self.log_c.push(d);
                }
            }
            while self.s.poll_transmit(self.now, &mut buf).is_some() {
                moved = true;
                self.c.recv(self.now, &buf);
                self.log_s.push(buf.clone());
            }
            if !moved {
                break;
            }
        }
    }

    fn connect(&mut self) {
        for _ in 0..50 {
            self.exchange();
            if self.c.is_established() && self.s.is_established() {
                // Let the last ACKs through.
                self.exchange();
                return;
            }
            let t = [self.c.timeout(), self.s.timeout()]
                .into_iter()
                .flatten()
                .min();
            let Some(t) = t else { break };
            self.now = self.now.max(t);
            self.c.handle_timeout(self.now);
            self.s.handle_timeout(self.now);
        }
        panic!(
            "no connection: client {:?} {:?}, server {:?} {:?}",
            self.c.state(),
            self.c.error(),
            self.s.state(),
            self.s.error()
        );
    }

    /// Client → server datagram (returned as sent), then server → client.
    fn ping(&mut self, msg: &[u8]) -> (Vec<u8>, Vec<u8>) {
        self.c.send(msg).unwrap();
        let mut buf = Vec::new();
        self.c.poll_transmit(self.now, &mut buf).unwrap();
        let up = buf.clone();
        self.s.recv(self.now, &up);
        assert_eq!(self.s.recv_datagram().as_deref(), Some(msg));
        self.s.send(b"pong").unwrap();
        self.s.poll_transmit(self.now, &mut buf).unwrap();
        let down = buf.clone();
        self.c.recv(self.now, &down);
        assert_eq!(self.c.recv_datagram().as_deref(), Some(&b"pong"[..]));
        (up, down)
    }
}

/// Checks that `d` is a protected record carrying `expect` (or no CID).
fn check_layout(v12: bool, d: &[u8], expect: &[u8]) {
    if v12 {
        if expect.is_empty() {
            assert_eq!(d[0], 23, "ordinary DTLS 1.2 record");
        } else {
            // tls12_cid, version, epoch 1, number, CID, length.
            assert_eq!(d[0], 25);
            assert_eq!(&d[1..5], &[0xfe, 0xfd, 0, 1]);
            assert_eq!(&d[11..11 + expect.len()], expect);
            let at = 11 + expect.len();
            let len = usize::from(u16::from_be_bytes([d[at], d[at + 1]]));
            assert_eq!(len, d.len() - at - 2);
            // AES-GCM: explicit nonce (8) + inner plaintext + type + tag.
            assert_eq!(datagram_connection_id(d, expect.len()), Some(expect));
        }
    } else {
        assert_eq!(d[0] & 0xe0, 0x20, "unified header");
        assert_eq!(d[0] & 0x10 != 0, !expect.is_empty(), "C bit");
        if !expect.is_empty() {
            assert_eq!(&d[1..1 + expect.len()], expect);
            let at = 1 + expect.len() + 2;
            let len = usize::from(u16::from_be_bytes([d[at], d[at + 1]]));
            assert_eq!(len, d.len() - at - 2);
            assert_eq!(datagram_connection_id(d, expect.len()), Some(expect));
        }
    }
}

/// Handshakes with CIDs of lengths 0, 1, 8 and 255, symmetric and
/// asymmetric, in DTLS 1.3 and DTLS 1.2.
#[test]
fn cid_lengths_both_versions() {
    let pairs = [
        (0, 0),
        (0, 8),
        (8, 0),
        (1, 1),
        (8, 8),
        (255, 4),
        (4, 255),
        (1, 255),
    ];
    for v12 in [false, true] {
        for (lc, ls) in pairs {
            let (cc, sc) = (cid(0xc0, lc), cid(0x5e, ls));
            let mut n = Net::new(v12, Some(&cc), Some(&sc));
            n.connect();
            assert!(n.c.connection_id_negotiated() && n.s.connection_id_negotiated());
            assert_eq!(n.c.peer_connection_id(), Some(sc.as_slice()));
            assert_eq!(n.s.peer_connection_id(), Some(cc.as_slice()));
            let expect_rx = |v: &Vec<u8>| {
                if v.is_empty() {
                    vec![]
                } else {
                    vec![v.clone()]
                }
            };
            assert_eq!(n.c.local_connection_ids(), expect_rx(&cc).as_slice());
            assert_eq!(n.s.local_connection_ids(), expect_rx(&sc).as_slice());
            for i in 0..3 {
                let (up, down) = n.ping(format!("v12={v12} {lc}/{ls} #{i}").as_bytes());
                check_layout(v12, &up, &sc);
                check_layout(v12, &down, &cc);
                assert!(n.s.last_datagram_is_newest());
            }
            assert!(n.c.error().is_none() && n.s.error().is_none());
        }
    }
}

/// DTLS 1.3: the handshake records protected at epoch 2 already carry the
/// CID (RFC 9147 §9.1).
#[test]
fn dtls13_handshake_records_carry_the_cid() {
    let (cc, sc) = (cid(1, 4), cid(2, 6));
    let mut n = Net::new(false, Some(&cc), Some(&sc));
    n.connect();
    let protected: Vec<_> = n.log_c.iter().filter(|d| d[0] & 0xe0 == 0x20).collect();
    assert!(!protected.is_empty());
    for d in protected {
        check_layout(false, d, &sc);
    }
    for d in n.log_s.iter().filter(|d| d[0] & 0xe0 == 0x20) {
        check_layout(false, d, &cc);
    }
}

/// CID offered by one side only: not negotiated, ordinary records.
#[test]
fn cid_not_negotiated_gives_plain_records() {
    for v12 in [false, true] {
        for (c, s) in [
            (Some(cid(1, 8)), None),
            (None, Some(cid(2, 8))),
            (None, None),
        ] {
            let mut n = Net::new(v12, c.as_deref(), s.as_deref());
            n.connect();
            assert!(!n.c.connection_id_negotiated() && !n.s.connection_id_negotiated());
            assert_eq!(n.c.peer_connection_id(), None);
            assert!(n.c.local_connection_ids().is_empty());
            let (up, down) = n.ping(b"no cid");
            check_layout(v12, &up, &[]);
            check_layout(v12, &down, &[]);
            assert_eq!(datagram_connection_id(&up, 8), None);
            // CID operations refused.
            assert!(matches!(
                n.c.send_new_connection_ids(&[&[0; 8]], CidUsage::Spare),
                Err(Error::InvalidConfig(_))
            ));
            assert!(matches!(
                n.c.request_connection_ids(1),
                Err(Error::InvalidConfig(_))
            ));
        }
    }
}

/// A record whose CID was modified, removed (C bit cleared) or replaced
/// is ignored, without closing the connection.
#[test]
fn tampered_cid_is_ignored() {
    for v12 in [false, true] {
        let sc = cid(0x77, 8);
        let mut n = Net::new(v12, Some(&cid(0x11, 8)), Some(&sc));
        n.connect();
        n.c.send(b"tampered").unwrap();
        let mut buf = Vec::new();
        n.c.poll_transmit(n.now, &mut buf).unwrap();
        let at = if v12 { 11 } else { 1 };
        // Last CID byte flipped.
        let mut bad = buf.clone();
        bad[at + 7] ^= 1;
        n.s.recv(n.now, &bad);
        assert_eq!(n.s.recv_datagram(), None);
        // CID marker removed: DTLS 1.3 C bit cleared, DTLS 1.2 ordinary type.
        let mut bad = buf.clone();
        if v12 {
            bad[0] = 23;
        } else {
            bad[0] &= !0x10;
        }
        n.s.recv(n.now, &bad);
        assert_eq!(n.s.recv_datagram(), None);
        // Untouched: accepted.
        n.s.recv(n.now, &buf);
        assert_eq!(n.s.recv_datagram().as_deref(), Some(&b"tampered"[..]));
        // Replay: ignored, and not "newest" (RFC 9146 §6).
        n.s.recv(n.now, &buf);
        assert_eq!(n.s.recv_datagram(), None);
        assert!(!n.s.last_datagram_is_newest());
        assert!(n.s.error().is_none());
        n.ping(b"still alive");
    }
}

/// A record with a CID sent to a connection that did not negotiate one
/// is ignored.
#[test]
fn cid_record_without_negotiation_is_ignored() {
    for v12 in [false, true] {
        let mut a = Net::new(v12, Some(&cid(1, 4)), Some(&cid(2, 4)));
        a.connect();
        a.c.send(b"x").unwrap();
        let mut buf = Vec::new();
        a.c.poll_transmit(a.now, &mut buf).unwrap();
        let mut b = Net::new(v12, None, None);
        b.connect();
        b.s.recv(b.now, &buf);
        assert_eq!(b.s.recv_datagram(), None);
        assert!(b.s.error().is_none());
        b.ping(b"ok");
    }
}

/// Server routing by CID: two clients, datagrams dispatched by
/// `datagram_connection_id`; a client whose "address" changes keeps its
/// connection (the connection never looks at addresses).
#[test]
fn routing_by_cid() {
    for v12 in [false, true] {
        let mut nets = [
            Net::new(v12, Some(&[]), Some(&cid(0xa0, 5))),
            Net::new(v12, Some(&[]), Some(&cid(0xb0, 5))),
        ];
        for n in &mut nets {
            n.connect();
        }
        // Datagrams from both clients, delivered in a shared order.
        let mut buf = Vec::new();
        let mut inbox = Vec::new();
        for (i, n) in nets.iter_mut().enumerate() {
            n.c.send(format!("client {i}").as_bytes()).unwrap();
            n.c.poll_transmit(n.now, &mut buf).unwrap();
            inbox.push(buf.clone());
        }
        inbox.reverse();
        for d in inbox {
            let id = datagram_connection_id(&d, 5).unwrap().to_vec();
            let n = nets
                .iter_mut()
                .find(|n| n.s.local_connection_ids().contains(&id))
                .unwrap();
            let now = n.now;
            n.s.recv(now, &d);
            assert!(n.s.last_datagram_is_newest());
        }
        for (i, n) in nets.iter_mut().enumerate() {
            assert_eq!(
                n.s.recv_datagram().as_deref(),
                Some(format!("client {i}").as_bytes())
            );
            // The client's empty CID: the server sends without CID.
            let (_, down) = n.ping(b"again");
            check_layout(v12, &down, &[]);
        }
    }
}

/// Plaintext `ClientHello` and garbage: no CID found.
#[test]
fn datagram_connection_id_edge_cases() {
    assert_eq!(datagram_connection_id(&[], 4), None);
    assert_eq!(datagram_connection_id(&[0x3e, 1, 2], 4), None);
    assert_eq!(
        datagram_connection_id(&[0x3e, 1, 2, 3, 4], 4),
        Some(&[1, 2, 3, 4][..])
    );
    assert_eq!(datagram_connection_id(&[0x2e, 1, 2, 3, 4], 4), None);
    assert_eq!(datagram_connection_id(&[0x3e, 1, 2, 3, 4], 0), None);
    let mut d12 = vec![25, 0xfe, 0xfd, 0, 1, 0, 0, 0, 0, 0, 7];
    d12.extend_from_slice(&[9, 8, 7]);
    assert_eq!(datagram_connection_id(&d12, 3), Some(&[9, 8, 7][..]));
    let mut n = Net::new(false, Some(&cid(1, 4)), Some(&cid(2, 4)));
    let mut buf = Vec::new();
    n.c.poll_transmit(n.now, &mut buf).unwrap();
    assert_eq!(
        datagram_connection_id(&buf, 4),
        None,
        "plaintext ClientHello"
    );
}

/// DTLS 1.3 `NewConnectionId` (immediate and spare) and
/// `RequestConnectionId`.
#[test]
fn dtls13_new_connection_id_flow() {
    let (cc, sc) = (cid(0x10, 6), cid(0x20, 6));
    let mut n = Net::new(false, Some(&cc), Some(&sc));
    n.connect();

    // Server: new CID to use at once, and one spare.
    let (new1, spare1) = (cid(0x30, 6), cid(0x31, 6));
    n.s.send_new_connection_ids(&[&new1, &spare1], CidUsage::Immediate)
        .unwrap();
    // One post-handshake message in flight at most.
    assert!(matches!(
        n.s.send_new_connection_ids(&[&cid(0x32, 6)], CidUsage::Spare),
        Err(Error::InvalidConfig(_))
    ));
    n.exchange();
    assert_eq!(n.c.peer_connection_id(), Some(new1.as_slice()));
    assert_eq!(n.c.spare_peer_connection_ids(), 1);
    assert_eq!(
        n.s.local_connection_ids(),
        &[sc.clone(), new1.clone(), spare1.clone()]
    );
    let (up, _) = n.ping(b"new cid");
    check_layout(false, &up, &new1);
    // The old CID stays accepted (reordered datagrams).
    assert!(n.s.local_connection_ids().contains(&sc));

    // New path: switch to the spare CID.
    assert!(n.c.use_spare_connection_id());
    assert!(!n.c.use_spare_connection_id());
    let (up, _) = n.ping(b"spare cid");
    check_layout(false, &up, &spare1);

    // Client asks for two more; the server answers with spares.
    n.c.request_connection_ids(2).unwrap();
    n.exchange();
    assert!(matches!(
        n.c.request_connection_ids(2),
        Err(Error::InvalidConfig(_))
    ));
    assert_eq!(n.s.take_connection_id_request(), Some(2));
    assert_eq!(n.s.take_connection_id_request(), None);
    let (s1, s2) = (cid(0x40, 6), cid(0x41, 6));
    n.s.send_new_connection_ids(&[&s1, &s2], CidUsage::Spare)
        .unwrap();
    n.exchange();
    assert_eq!(n.c.spare_peer_connection_ids(), 2);
    assert_eq!(n.c.peer_connection_id(), Some(spare1.as_slice()));
    // Answered: a new request is possible.
    n.c.request_connection_ids(1).unwrap();
    n.exchange();

    // The client announces its own new CID too.
    let cnew = cid(0x50, 6);
    n.c.send_new_connection_ids(&[&cnew], CidUsage::Immediate)
        .unwrap();
    n.exchange();
    let (_, down) = n.ping(b"both renewed");
    check_layout(false, &down, &cnew);

    // KeyUpdate still works with CIDs.
    n.c.key_update(true).unwrap();
    n.exchange();
    n.ping(b"after key update");
    assert!(n.c.error().is_none() && n.s.error().is_none());
}

/// Invalid uses of the CID API, and checks of the configuration.
#[test]
fn cid_api_rejections() {
    // Configured CID too long.
    let ca = Ca::new("DTLS CID CA");
    let (cc, sc) = configs(&ca, false);
    let long = vec![0u8; 256];
    assert!(
        DtlsConnection::client(
            Arc::clone(&cc),
            HOST,
            dtls(false, Some(&long)),
            None,
            Instant::now()
        )
        .is_err()
    );
    assert!(DtlsConnection::server(sc, dtls(false, Some(&long)), Instant::now()).is_err());

    // Wrong length, too many CIDs, empty own CID.
    let mut n = Net::new(false, Some(&[]), Some(&cid(1, 4)));
    n.connect();
    assert!(
        n.s.send_new_connection_ids(&[&[1, 2, 3][..]], CidUsage::Spare)
            .is_err()
    );
    assert!(n.s.send_new_connection_ids(&[], CidUsage::Spare).is_err());
    let many: Vec<Vec<u8>> = (0..9).map(|i| cid(i, 4)).collect();
    let refs: Vec<&[u8]> = many.iter().map(Vec::as_slice).collect();
    assert!(n.s.send_new_connection_ids(&refs, CidUsage::Spare).is_err());
    // The client receives no CID: it cannot announce any.
    assert!(
        n.c.send_new_connection_ids(&[&[][..]], CidUsage::Spare)
            .is_err()
    );
    // The server sends an empty CID: it cannot request any.
    assert!(n.s.request_connection_ids(1).is_err());
    n.c.request_connection_ids(1).unwrap();

    // DTLS 1.2: no CID update (RFC 9146 §3).
    let mut n = Net::new(true, Some(&cid(1, 4)), Some(&cid(2, 4)));
    n.connect();
    assert!(
        n.s.send_new_connection_ids(&[&cid(3, 4)], CidUsage::Spare)
            .is_err()
    );
    assert!(n.c.request_connection_ids(1).is_err());
}

/// More than 16 `RequestConnectionId`: `too_many_cids_requested`.
#[test]
fn too_many_cid_requests() {
    let mut n = Net::new(false, Some(&cid(1, 4)), Some(&cid(2, 4)));
    n.connect();
    for i in 0..17u8 {
        n.c.request_connection_ids(1).unwrap();
        n.exchange();
        if i < 16 {
            assert_eq!(n.s.take_connection_id_request(), Some(1));
            n.s.send_new_connection_ids(&[&cid(0x60 + i, 4)], CidUsage::Spare)
                .unwrap();
            n.exchange();
        }
    }
    // Beyond 16 own CIDs, the oldest unused ones were forgotten.
    assert_eq!(
        n.s.error().and_then(Error::alert),
        Some(AlertDescription::TooManyCidsRequested)
    );
    assert!(n.c.is_closed());
    assert_eq!(n.s.local_connection_ids().len(), 16);
    assert!(n.s.local_connection_ids().contains(&cid(2, 4)));
}
