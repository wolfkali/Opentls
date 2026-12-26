//! DTLS connections and the QUIC-TLS interface through the façade, in
//! memory with a simulated clock: DTLS 1.3 handshake and data both ways,
//! cookie exchange, loss, reordering and retransmission timeouts,
//! resumption, key update, hardened DTLS 1.2 only on opt-in, failures
//! (wrong name, untrusted root, handshake timeout, data before the
//! handshake); QUIC-TLS handshake bytes per level with equal secrets on both
//! sides, transport parameters, resumption, ALPN missing or not shared;
//! Exported Authenticators (RFC 9261) on DTLS 1.3, hardened DTLS 1.2 and
//! QUIC-TLS endpoints.
//! Interoperability with OpenSSL's DTLS 1.2 (`s_server -dtls1_2 -listen`,
//! `s_client -dtls1_2`) when `openssl` 4 is present (OpenSSL has no DTLS
//! 1.3).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    missing_docs
)]

mod common;

use common::{Ca, HOST};
use opentls::{
    CertificateError, ClientConfig, DtlsClientConnection, DtlsServerConnection, EncryptionLevel,
    ErrorKind, ExportedAuthenticator, ProtocolVersion, ProtocolVersions, Purpose, QuicKeys,
    QuicTlsClient, QuicTlsServer, ServerConfig,
};
use std::time::{Duration, Instant};

// ----- DTLS -----

fn client_config(ca: &Ca, versions: ProtocolVersions) -> ClientConfig {
    ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .alpn_protocols(["coap"])
        .protocol_versions(versions)
        .build()
        .unwrap()
}

fn server_config(ca: &Ca, versions: ProtocolVersions) -> ServerConfig {
    ServerConfig::builder(ca.server())
        .alpn_protocols(["coap"])
        .protocol_versions(versions)
        .build()
        .unwrap()
}

type Filter = Box<dyn FnMut(usize) -> bool>;

/// In-memory datagram network with a simulated clock.
struct Net {
    c: DtlsClientConnection,
    s: DtlsServerConnection,
    now: Instant,
    /// Drop the n-th client datagram (1-based count)?
    drop_c: Filter,
    /// Drop the n-th server datagram?
    drop_s: Filter,
    /// Reverse the datagrams of each burst.
    reorder: bool,
    nc: usize,
    ns: usize,
    /// First error of each side.
    ec: Option<opentls::Error>,
    es: Option<opentls::Error>,
}

impl Net {
    fn new(c: DtlsClientConnection, s: DtlsServerConnection, now: Instant) -> Self {
        Self {
            c,
            s,
            now,
            drop_c: Box::new(|_| false),
            drop_s: Box::new(|_| false),
            reorder: false,
            nc: 0,
            ns: 0,
            ec: None,
            es: None,
        }
    }

    fn pair(cc: &ClientConfig, sc: &ServerConfig) -> Self {
        let now = Instant::now();
        let c = DtlsClientConnection::new(cc, HOST, now).unwrap();
        Self::new(c, DtlsServerConnection::new(sc), now)
    }

    /// Moves datagrams until nothing moves; returns whether any moved.
    fn exchange(&mut self) -> bool {
        let mut any = false;
        for _ in 0..1000 {
            let mut batch = Vec::new();
            for d in self.c.take_datagrams(self.now) {
                assert!(d.len() <= 1200);
                self.nc += 1;
                if !(self.drop_c)(self.nc) {
                    batch.push(d);
                }
            }
            if self.reorder {
                batch.reverse();
            }
            let moved_c = !batch.is_empty();
            for d in batch {
                if let Err(e) = self.s.read_datagram(self.now, &d) {
                    self.es.get_or_insert(e);
                }
            }
            let mut batch = Vec::new();
            for d in self.s.take_datagrams(self.now) {
                assert!(d.len() <= 1200);
                self.ns += 1;
                if !(self.drop_s)(self.ns) {
                    batch.push(d);
                }
            }
            if self.reorder {
                batch.reverse();
            }
            let moved_s = !batch.is_empty();
            for d in batch {
                if let Err(e) = self.c.read_datagram(self.now, &d) {
                    self.ec.get_or_insert(e);
                }
            }
            if !moved_c && !moved_s {
                break;
            }
            any = true;
        }
        any
    }

    /// Advances the clock to the next deadline and fires it.
    fn tick(&mut self) -> bool {
        let Some(t) = [self.c.next_timeout(), self.s.next_timeout()]
            .into_iter()
            .flatten()
            .min()
        else {
            return false;
        };
        self.now = self.now.max(t);
        if let Err(e) = self.c.handle_timeout(self.now) {
            self.ec.get_or_insert(e);
        }
        if let Err(e) = self.s.handle_timeout(self.now) {
            self.es.get_or_insert(e);
        }
        true
    }

    /// Exchanges and fires timers until both sides are established (or
    /// `rounds` timers have fired).
    fn run(&mut self, rounds: usize) {
        self.exchange();
        for _ in 0..rounds {
            if self.c.is_established() && self.s.is_established() {
                break;
            }
            if self.ec.is_some() || self.es.is_some() || !self.tick() {
                break;
            }
            self.exchange();
        }
        // Last acknowledgements.
        self.exchange();
    }

    fn established(&self) -> bool {
        self.c.is_established() && self.s.is_established()
    }
}

#[test]
fn dtls13_loopback() {
    let ca = Ca::new("DTLS CA");
    let cc = client_config(&ca, ProtocolVersions::Tls13Only);
    let sc = server_config(&ca, ProtocolVersions::Tls13Only);
    let mut net = Net::pair(&cc, &sc);
    assert!(net.c.is_handshaking() && net.s.is_handshaking());
    assert!(net.c.send(b"too early").is_err());
    net.run(10);
    assert!(net.established(), "{:?} {:?}", net.ec, net.es);
    for side in [net.c.protocol_version(), net.s.protocol_version()] {
        assert_eq!(side, Some(ProtocolVersion::Dtls13));
    }
    assert_eq!(ProtocolVersion::Dtls13.name(), "DTLSv1.3");
    assert_eq!(net.c.alpn_protocol(), Some(&b"coap"[..]));
    assert_eq!(net.s.alpn_protocol(), Some(&b"coap"[..]));
    assert_eq!(net.c.cipher_suite(), net.s.cipher_suite());
    assert!(net.c.key_exchange_group().unwrap().is_post_quantum());
    assert_eq!(net.s.server_name(), Some(HOST));
    assert!(net.s.hello_accepted());
    assert_eq!(net.c.peer_certificates().len(), 1);
    assert!(net.s.peer_certificates().is_empty());
    assert!(!net.c.is_resumed());

    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    net.c
        .export_keying_material(b"EXPORTER-test", None, &mut a)
        .unwrap();
    net.s
        .export_keying_material(b"EXPORTER-test", None, &mut b)
        .unwrap();
    assert_eq!(a, b);

    net.c.send(b"GET /temp").unwrap();
    net.exchange();
    assert_eq!(net.s.recv().as_deref(), Some(&b"GET /temp"[..]));
    assert_eq!(net.s.recv(), None);
    net.s.send(b"21.5").unwrap();
    net.exchange();
    assert_eq!(net.c.recv().as_deref(), Some(&b"21.5"[..]));

    // Too large for one datagram.
    assert_eq!(
        net.c.send(&[0u8; 1500]).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );

    // Key update, acknowledged, then data under the new keys.
    net.c.key_update(true).unwrap();
    net.exchange();
    net.c.send(b"after update").unwrap();
    net.s.send(b"server after update").unwrap();
    net.exchange();
    assert_eq!(net.s.recv().as_deref(), Some(&b"after update"[..]));
    assert_eq!(net.c.recv().as_deref(), Some(&b"server after update"[..]));

    net.c.close();
    net.exchange();
    assert!(net.c.is_closed());
    assert!(net.s.peer_has_closed());
    assert!(net.c.send(b"closed").is_err());
}

#[test]
fn dtls13_cookie_exchange_before_state() {
    let ca = Ca::new("DTLS CA");
    let cc = client_config(&ca, ProtocolVersions::Tls13Only);
    let sc = server_config(&ca, ProtocolVersions::Tls13Only);
    let now = Instant::now();
    let mut c = DtlsClientConnection::new(&cc, HOST, now).unwrap();
    let mut s = DtlsServerConnection::new(&sc);
    assert!(!s.hello_accepted() && s.next_timeout().is_none());
    // First ClientHello: the server answers with a cookie
    // (HelloRetryRequest) and keeps no handshake state.
    for d in c.take_datagrams(now) {
        s.read_datagram(now, &d).unwrap();
    }
    assert!(!s.hello_accepted());
    let hrr = s.take_datagrams(now);
    assert!(!hrr.is_empty());
    for d in &hrr {
        c.read_datagram(now, d).unwrap();
    }
    // Second ClientHello with the cookie: accepted.
    for d in c.take_datagrams(now) {
        s.read_datagram(now, &d).unwrap();
    }
    assert!(s.hello_accepted());
    let mut net = Net::new(c, s, now);
    net.run(10);
    assert!(net.established(), "{:?} {:?}", net.ec, net.es);
}

#[test]
fn dtls13_loss_reordering_and_retransmission() {
    let ca = Ca::new("DTLS CA");
    let cc = client_config(&ca, ProtocolVersions::Tls13Only);
    let sc = server_config(&ca, ProtocolVersions::Tls13Only);
    let mut net = Net::pair(&cc, &sc);
    // The first ClientHello, the first datagrams of the server's flight
    // and one later client datagram are lost; every burst is reversed.
    net.drop_c = Box::new(|n| n == 1 || n == 4);
    net.drop_s = Box::new(|n| n == 2 || n == 3);
    net.reorder = true;
    let start = net.now;
    net.run(20);
    assert!(net.established(), "{:?} {:?}", net.ec, net.es);
    // Retransmission timers fired.
    assert!(net.now > start);
    net.reorder = false;
    net.c.send(b"ping").unwrap();
    net.exchange();
    assert_eq!(net.s.recv().as_deref(), Some(&b"ping"[..]));
}

#[test]
fn dtls13_handshake_timeout() {
    let ca = Ca::new("DTLS CA");
    let cc = client_config(&ca, ProtocolVersions::Tls13Only);
    let mut now = Instant::now();
    let mut c = DtlsClientConnection::new(&cc, HOST, now).unwrap();
    // Nobody answers: retransmissions, then the handshake deadline.
    let mut sent = 0;
    let mut err = None;
    for _ in 0..64 {
        sent += c.take_datagrams(now).len();
        let Some(t) = c.next_timeout() else { break };
        now = t;
        if let Err(e) = c.handle_timeout(now) {
            err = Some(e);
            break;
        }
    }
    assert!(sent > 1, "ClientHello retransmitted");
    assert_eq!(err.unwrap().kind(), ErrorKind::Io);
    assert!(c.is_closed() && c.next_timeout().is_none());
}

#[test]
fn dtls_certificate_failures() {
    let ca = Ca::new("DTLS CA");
    let sc = server_config(&ca, ProtocolVersions::Tls13Only);
    // Wrong name.
    let cc = client_config(&ca, ProtocolVersions::Tls13Only);
    let now = Instant::now();
    let c = DtlsClientConnection::new(&cc, "other.example", now).unwrap();
    let mut net = Net::new(c, DtlsServerConnection::new(&sc), now);
    net.run(10);
    assert!(!net.c.is_established());
    assert_eq!(
        net.ec.unwrap().kind(),
        ErrorKind::Certificate(CertificateError::NameMismatch)
    );
    assert!(net.c.is_closed());
    // The server received the alert.
    assert!(net.es.is_some());

    // Untrusted root.
    let other = Ca::new("Other CA");
    let cc = client_config(&other, ProtocolVersions::Tls13Only);
    let mut net = Net::pair(&cc, &sc);
    net.run(10);
    assert_eq!(
        net.ec.unwrap().kind(),
        ErrorKind::Certificate(CertificateError::UnknownIssuer)
    );
}

#[test]
fn dtls_resumption() {
    let ca = Ca::new("DTLS CA");
    let cc = client_config(&ca, ProtocolVersions::Tls13Only);
    let sc = server_config(&ca, ProtocolVersions::Tls13Only);
    let mut net = Net::pair(&cc, &sc);
    net.run(10);
    assert!(net.established());
    net.exchange();
    let mut sessions = net.c.take_sessions();
    assert!(!sessions.is_empty(), "tickets issued by default");
    let session = sessions.remove(0);
    let now = Instant::now();
    let c = DtlsClientConnection::resume(&cc, HOST, session, now).unwrap();
    let mut net = Net::new(c, DtlsServerConnection::new(&sc), now);
    net.run(10);
    assert!(net.established(), "{:?} {:?}", net.ec, net.es);
    assert!(net.c.is_resumed() && net.s.is_resumed());
}

#[test]
fn hardened_dtls12_only_on_opt_in() {
    let ca = Ca::new("DTLS CA");
    let both = ProtocolVersions::Tls13AndHardenedTls12;
    // Not opted in: refused at creation.
    let cc13 = client_config(&ca, ProtocolVersions::Tls13Only);
    assert_eq!(
        DtlsClientConnection::new_hardened_dtls12(&cc13, HOST, Instant::now())
            .unwrap_err()
            .kind(),
        ErrorKind::Config
    );
    // Opted in on both sides: DTLS 1.2.
    let cc = client_config(&ca, both);
    let sc = server_config(&ca, both);
    let now = Instant::now();
    let c = DtlsClientConnection::new_hardened_dtls12(&cc, HOST, now).unwrap();
    let mut net = Net::new(c, DtlsServerConnection::new(&sc), now);
    net.run(10);
    assert!(net.established(), "{:?} {:?}", net.ec, net.es);
    assert_eq!(net.c.protocol_version(), Some(ProtocolVersion::Dtls12));
    assert_eq!(net.s.protocol_version(), Some(ProtocolVersion::Dtls12));
    assert!(net.c.key_update(false).is_err());
    net.c.send(b"v12").unwrap();
    net.exchange();
    assert_eq!(net.s.recv().as_deref(), Some(&b"v12"[..]));
    // The same opted-in server still speaks DTLS 1.3 to a DTLS 1.3 client.
    let mut net = Net::pair(&cc, &sc);
    net.run(10);
    assert!(net.established());
    assert_eq!(net.s.protocol_version(), Some(ProtocolVersion::Dtls13));
    // A DTLS 1.3-only server refuses a DTLS 1.2 client.
    let sc13 = server_config(&ca, ProtocolVersions::Tls13Only);
    let now = Instant::now();
    let c = DtlsClientConnection::new_hardened_dtls12(&cc, HOST, now).unwrap();
    let mut net = Net::new(c, DtlsServerConnection::new(&sc13), now);
    net.run(10);
    assert!(!net.established());
    assert!(net.c.protocol_version().is_none());
}

/// `max_fragment_length` (RFC 6066 §4) in DTLS 1.3 and DTLS 1.2: reported
/// on both sides, and `send` bounded by it.
#[test]
fn dtls_max_fragment_length() {
    let ca = Ca::new("DTLS CA");
    let both = ProtocolVersions::Tls13AndHardenedTls12;
    let cc = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .protocol_versions(both)
        .max_fragment_length(opentls::MaxFragmentLength::Bytes512)
        .build()
        .unwrap();
    let sc = server_config(&ca, both);
    for dtls12 in [false, true] {
        let now = Instant::now();
        let c = if dtls12 {
            DtlsClientConnection::new_hardened_dtls12(&cc, HOST, now).unwrap()
        } else {
            DtlsClientConnection::new(&cc, HOST, now).unwrap()
        };
        let mut net = Net::new(c, DtlsServerConnection::new(&sc), now);
        net.run(10);
        assert!(net.established(), "{:?} {:?}", net.ec, net.es);
        let want = Some(opentls::MaxFragmentLength::Bytes512);
        assert_eq!(net.c.max_fragment_length(), want);
        assert_eq!(net.s.max_fragment_length(), want);
        assert_eq!(net.c.max_send_size(), 512);
        assert_eq!(net.s.max_send_size(), 512);
        assert_eq!(
            net.c.send(&[0; 513]).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        net.c.send(&[7; 512]).unwrap();
        net.exchange();
        assert_eq!(net.s.recv().map(|d| d.len()), Some(512));
    }
    // Not requested: no limit but the datagram size.
    let mut net = Net::pair(&client_config(&ca, both), &sc);
    net.run(10);
    assert!(net.established());
    assert_eq!(net.c.max_fragment_length(), None);
    assert!(net.c.max_send_size() > 1100);
}

/// Raw public keys (RFC 7250) in hardened DTLS 1.2, both directions.
#[test]
fn dtls12_raw_public_keys() {
    let ca = Ca::new("DTLS CA");
    let both = ProtocolVersions::Tls13AndHardenedTls12;
    let key_only = || {
        let p = ca.issue("DNS:unused.example", "serverAuth");
        opentls::Identity::from_key_pem(p.key.as_bytes()).unwrap()
    };
    let (server_id, client_id) = (key_only(), key_only());
    let sc = ServerConfig::builder_raw_public_key(server_id.clone())
        .client_auth(opentls::ClientAuth::RequiredRawPublicKeys(vec![
            client_id.raw_public_key().unwrap(),
        ]))
        .protocol_versions(both)
        .build()
        .unwrap();
    let cc = ClientConfig::builder()
        .trusted_raw_public_keys([server_id.raw_public_key().unwrap()])
        .client_identity(client_id.clone())
        .protocol_versions(both)
        .build()
        .unwrap();
    let now = Instant::now();
    let c = DtlsClientConnection::new_hardened_dtls12(&cc, HOST, now).unwrap();
    let mut net = Net::new(c, DtlsServerConnection::new(&sc), now);
    net.run(10);
    assert!(net.established(), "{:?} {:?}", net.ec, net.es);
    assert_eq!(net.c.protocol_version(), Some(ProtocolVersion::Dtls12));
    assert_eq!(
        net.c.peer_raw_public_key(),
        Some(server_id.raw_public_key().unwrap())
    );
    assert_eq!(
        net.s.peer_raw_public_key(),
        Some(client_id.raw_public_key().unwrap())
    );
    // An untrusted client key is refused.
    let stranger = ClientConfig::builder()
        .trusted_raw_public_keys([server_id.raw_public_key().unwrap()])
        .client_identity(key_only())
        .protocol_versions(both)
        .build()
        .unwrap();
    let now = Instant::now();
    let c = DtlsClientConnection::new_hardened_dtls12(&stranger, HOST, now).unwrap();
    let mut net = Net::new(c, DtlsServerConnection::new(&sc), now);
    net.run(10);
    assert!(!net.established());
    assert_eq!(
        net.es.and_then(|e| e.certificate_error()),
        Some(CertificateError::UntrustedRawPublicKey)
    );
}

#[test]
fn dtls_refuses_ech_and_bad_names() {
    let ca = Ca::new("DTLS CA");
    let key = opentls::EchKey::generate(1, "public.example").unwrap();
    let cc = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .ech_config_list(&key.config_list().unwrap())
        .build()
        .unwrap();
    assert!(DtlsClientConnection::new(&cc, HOST, Instant::now()).is_err());
    let cc = client_config(&ca, ProtocolVersions::Tls13Only);
    assert_eq!(
        DtlsClientConnection::new(&cc, "bad name!", Instant::now())
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
    // A server fed garbage stays without a handshake.
    let sc = server_config(&ca, ProtocolVersions::Tls13Only);
    let mut s = DtlsServerConnection::new(&sc);
    let _ = s.read_datagram(Instant::now(), b"\x16garbage");
    assert!(!s.hello_accepted() && !s.is_established());
    assert!(s.send(b"x").is_err());
}

// ----- QUIC-TLS -----

const CTP: &[u8] = b"\x01\x04\x80\x00\x75\x30";
const STP: &[u8] = b"\x03\x02\x45\xc0";

fn quic_configs(ca: &Ca, alpn_c: &[&str], alpn_s: &[&str]) -> (ClientConfig, ServerConfig) {
    let cc = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .alpn_protocols(alpn_c.iter().copied())
        .build()
        .unwrap();
    let sc = ServerConfig::builder(ca.server())
        .alpn_protocols(alpn_s.iter().copied())
        .build()
        .unwrap();
    (cc, sc)
}

/// Secrets collected by one side.
#[derive(Default)]
struct Collected(Vec<QuicKeys>);

impl Collected {
    fn grab(&mut self, f: &mut dyn FnMut(EncryptionLevel) -> Option<QuicKeys>) {
        for l in [
            EncryptionLevel::Initial,
            EncryptionLevel::Handshake,
            EncryptionLevel::OneRtt,
        ] {
            if let Some(k) = f(l) {
                self.0.push(k);
            }
        }
    }

    fn secret(&self, level: EncryptionLevel, write: bool) -> Vec<u8> {
        let found: Vec<&[u8]> = self
            .0
            .iter()
            .filter(|k| k.level() == level)
            .filter_map(|k| {
                if write {
                    k.write_secret()
                } else {
                    k.read_secret()
                }
            })
            .collect();
        assert_eq!(found.len(), 1, "{level:?} write={write}");
        found[0].to_vec()
    }
}

/// Shuttles handshake bytes per level; returns the first error of each
/// side.
fn quic_pump(
    c: &mut QuicTlsClient,
    s: &mut QuicTlsServer,
    ck: &mut Collected,
    sk: &mut Collected,
) -> (opentls::Result<()>, opentls::Result<()>) {
    let (mut rc, mut rs) = (Ok(()), Ok(()));
    for _ in 0..32 {
        let mut moved = false;
        while let Some((l, d)) = c.write_handshake() {
            moved = true;
            if rs.is_ok() {
                rs = s.read_handshake(l, &d);
            }
        }
        sk.grab(&mut |l| s.keys(l));
        while let Some((l, d)) = s.write_handshake() {
            moved = true;
            if rc.is_ok() {
                rc = c.read_handshake(l, &d);
            }
        }
        ck.grab(&mut |l| c.keys(l));
        if !moved {
            break;
        }
    }
    (rc, rs)
}

#[test]
fn quic_tls_loopback() {
    let ca = Ca::new("QUIC CA");
    let (cc, sc) = quic_configs(&ca, &["h3"], &["h3"]);
    let mut c = QuicTlsClient::new(&cc, HOST, CTP).unwrap();
    let mut s = QuicTlsServer::new(&sc, STP).unwrap();
    // The ClientHello travels at the Initial level.
    assert!(c.keys(EncryptionLevel::Handshake).is_none());
    let (mut ck, mut sk) = (Collected::default(), Collected::default());
    let (rc, rs) = quic_pump(&mut c, &mut s, &mut ck, &mut sk);
    rc.unwrap();
    rs.unwrap();
    assert!(!c.is_handshaking() && !s.is_handshaking());
    assert_eq!(c.protocol_version(), Some(ProtocolVersion::Tls13));
    assert_eq!(c.alpn_protocol(), Some(&b"h3"[..]));
    assert_eq!(s.alpn_protocol(), Some(&b"h3"[..]));
    assert_eq!(c.cipher_suite(), s.cipher_suite());
    assert!(c.key_exchange_group().unwrap().is_post_quantum());
    assert_eq!(s.server_name(), Some(HOST));
    assert_eq!(c.peer_certificates().len(), 1);
    // Transport parameters exchanged.
    assert_eq!(c.local_transport_parameters(), CTP);
    assert_eq!(s.local_transport_parameters(), STP);
    assert_eq!(c.peer_transport_parameters(), Some(STP));
    assert_eq!(s.peer_transport_parameters(), Some(CTP));
    // Equal secrets per level and direction, none for Initial.
    for l in [EncryptionLevel::Handshake, EncryptionLevel::OneRtt] {
        assert_eq!(ck.secret(l, true), sk.secret(l, false));
        assert_eq!(sk.secret(l, true), ck.secret(l, false));
        assert_ne!(ck.secret(l, true), ck.secret(l, false));
    }
    assert!(ck.0.iter().all(|k| k.level() != EncryptionLevel::Initial));
    assert!(
        ck.0.iter()
            .all(|k| Some(k.cipher_suite()) == c.cipher_suite())
    );
    // Secrets are not printed.
    let text = format!("{:?}", ck.0);
    assert!(text.contains("redacted"));
    assert_eq!(c.crypto_error_code(), None);
    let (mut a, mut b) = ([0u8; 16], [0u8; 16]);
    c.export_keying_material(b"EXPORTER-quic", None, &mut a)
        .unwrap();
    s.export_keying_material(b"EXPORTER-quic", None, &mut b)
        .unwrap();
    assert_eq!(a, b);

    // Resumption with a ticket sent at the 1-RTT level.
    let mut sessions = c.take_sessions();
    assert!(!sessions.is_empty());
    let mut c = QuicTlsClient::resume(&cc, HOST, CTP, sessions.remove(0)).unwrap();
    let mut s = QuicTlsServer::new(&sc, STP).unwrap();
    let (mut ck, mut sk) = (Collected::default(), Collected::default());
    let (rc, rs) = quic_pump(&mut c, &mut s, &mut ck, &mut sk);
    rc.unwrap();
    rs.unwrap();
    assert!(c.is_resumed() && s.is_resumed());
    assert_eq!(
        ck.secret(EncryptionLevel::OneRtt, true),
        sk.secret(EncryptionLevel::OneRtt, false)
    );
}

#[test]
fn quic_tls_requires_alpn() {
    let ca = Ca::new("QUIC CA");
    let (cc, sc) = quic_configs(&ca, &[], &[]);
    assert_eq!(
        QuicTlsClient::new(&cc, HOST, CTP).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        QuicTlsServer::new(&sc, STP).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    // No protocol in common: the handshake fails with
    // no_application_protocol (120), CRYPTO_ERROR 0x0178.
    let (cc, sc) = quic_configs(&ca, &["h3"], &["doq"]);
    let mut c = QuicTlsClient::new(&cc, HOST, CTP).unwrap();
    let mut s = QuicTlsServer::new(&sc, STP).unwrap();
    let (mut ck, mut sk) = (Collected::default(), Collected::default());
    let (_, rs) = quic_pump(&mut c, &mut s, &mut ck, &mut sk);
    assert!(rs.is_err());
    assert_eq!(s.crypto_error_code(), Some(0x0100 + 120));
    assert!(s.keys(EncryptionLevel::OneRtt).is_none());
    // Transport parameters too long.
    let (cc, _) = quic_configs(&ca, &["h3"], &["h3"]);
    assert!(QuicTlsClient::new(&cc, HOST, &[0u8; 5000]).is_err());
}

#[test]
fn quic_tls_uses_tls13_of_an_opted_in_configuration() {
    let ca = Ca::new("QUIC CA");
    let cc = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .alpn_protocols(["h3"])
        .protocol_versions(ProtocolVersions::Tls13AndHardenedTls12)
        .build()
        .unwrap();
    let sc = ServerConfig::builder(ca.server())
        .alpn_protocols(["h3"])
        .protocol_versions(ProtocolVersions::Tls13AndHardenedTls12)
        .build()
        .unwrap();
    let mut c = QuicTlsClient::new(&cc, HOST, CTP).unwrap();
    let mut s = QuicTlsServer::new(&sc, STP).unwrap();
    let (mut ck, mut sk) = (Collected::default(), Collected::default());
    let (rc, rs) = quic_pump(&mut c, &mut s, &mut ck, &mut sk);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(s.protocol_version(), Some(ProtocolVersion::Tls13));
}

#[test]
fn quic_tls_refuses_wrong_level_and_wrong_name() {
    let ca = Ca::new("QUIC CA");
    let (cc, sc) = quic_configs(&ca, &["h3"], &["h3"]);
    let mut c = QuicTlsClient::new(&cc, HOST, CTP).unwrap();
    let mut s = QuicTlsServer::new(&sc, STP).unwrap();
    let (_, hello) = c.write_handshake().unwrap();
    assert!(
        s.read_handshake(EncryptionLevel::Handshake, &hello)
            .is_err()
    );
    assert!(s.crypto_error_code().is_some());

    let mut c = QuicTlsClient::new(&cc, "other.example", CTP).unwrap();
    let mut s = QuicTlsServer::new(&sc, STP).unwrap();
    let (mut ck, mut sk) = (Collected::default(), Collected::default());
    let (rc, _) = quic_pump(&mut c, &mut s, &mut ck, &mut sk);
    assert_eq!(
        rc.unwrap_err().kind(),
        ErrorKind::Certificate(CertificateError::NameMismatch)
    );
    assert_eq!(c.crypto_error_code(), Some(0x0100 + 42));
    assert!(ck.0.iter().all(|k| k.level() != EncryptionLevel::OneRtt));
}

// ----- Exported Authenticators (RFC 9261) -----

/// Both directions, a declined request, a spontaneous server
/// authenticator and replay refusals on an established DTLS pair.
fn dtls_exported_authenticators(net: &mut Net, ca: &Ca) {
    let other = ca.server();
    // The client asks the server.
    let request = net.c.exported_authenticator_request(Some(HOST)).unwrap();
    let auth = net
        .s
        .exported_authenticator(Some(&request), Some(&other))
        .unwrap();
    let v = net
        .c
        .validate_exported_authenticator(Some(&request), &auth)
        .unwrap();
    v.verify(&ca.anchors(), &Purpose::server(HOST), None)
        .unwrap();
    assert!(
        net.c
            .validate_exported_authenticator(Some(&request), &auth)
            .is_err()
    );
    // The server asks the client.
    let request = net
        .s
        .exported_authenticator_request(Some(&ca.anchors()))
        .unwrap();
    let auth = net
        .c
        .exported_authenticator(&request, Some(&ca.client()))
        .unwrap();
    let v = net
        .s
        .validate_exported_authenticator(&request, &auth)
        .unwrap();
    v.verify(&ca.anchors(), &Purpose::Client, None).unwrap();
    // Declined.
    let request = net.s.exported_authenticator_request(None).unwrap();
    let empty = net.c.exported_authenticator(&request, None).unwrap();
    assert!(matches!(
        net.s
            .validate_exported_authenticator(&request, &empty)
            .unwrap(),
        ExportedAuthenticator::Declined { .. }
    ));
    // Spontaneous, then replayed.
    let auth = net.s.exported_authenticator(None, Some(&other)).unwrap();
    assert!(net.c.validate_exported_authenticator(None, &auth).is_ok());
    assert_eq!(
        net.c
            .validate_exported_authenticator(None, &auth)
            .unwrap_err()
            .kind(),
        ErrorKind::Protocol
    );
    // Data still flows.
    net.c.send(b"after EA").unwrap();
    net.exchange();
    assert_eq!(net.s.recv().as_deref(), Some(&b"after EA"[..]));
}

#[test]
fn dtls13_exported_authenticators() {
    let ca = Ca::new("DTLS EA CA");
    let cc = client_config(&ca, ProtocolVersions::Tls13Only);
    let sc = server_config(&ca, ProtocolVersions::Tls13Only);
    let mut net = Net::pair(&cc, &sc);
    // Before the handshake (the server has no connection yet).
    assert_eq!(
        net.c
            .exported_authenticator_request(None)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        net.s
            .exported_authenticator_request(None)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
    net.run(10);
    assert!(net.established());
    dtls_exported_authenticators(&mut net, &ca);
}

#[test]
fn hardened_dtls12_exported_authenticators() {
    let ca = Ca::new("DTLS EA CA");
    let both = ProtocolVersions::Tls13AndHardenedTls12;
    let cc = client_config(&ca, both);
    let sc = server_config(&ca, both);
    let now = Instant::now();
    let c = DtlsClientConnection::new_hardened_dtls12(&cc, HOST, now).unwrap();
    let mut net = Net::new(c, DtlsServerConnection::new(&sc), now);
    net.run(10);
    assert!(net.established());
    assert_eq!(net.c.protocol_version(), Some(ProtocolVersion::Dtls12));
    dtls_exported_authenticators(&mut net, &ca);
}

#[test]
fn quic_tls_exported_authenticators() {
    let ca = Ca::new("QUIC EA CA");
    let (cc, sc) = quic_configs(&ca, &["h3"], &["h3"]);
    let mut c = QuicTlsClient::new(&cc, HOST, CTP).unwrap();
    let mut s = QuicTlsServer::new(&sc, STP).unwrap();
    // Before the handshake.
    assert_eq!(
        c.exported_authenticator_request(None).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    let (mut ck, mut sk) = (Collected::default(), Collected::default());
    let (rc, rs) = quic_pump(&mut c, &mut s, &mut ck, &mut sk);
    rc.unwrap();
    rs.unwrap();
    // The client asks the server for another name.
    let other = {
        let p = ca.issue("DNS:other.example", "serverAuth");
        opentls::Identity::from_pem(p.chain.as_bytes(), p.key.as_bytes()).unwrap()
    };
    let request = c
        .exported_authenticator_request(Some("other.example"))
        .unwrap();
    let auth = s
        .exported_authenticator(Some(&request), Some(&other))
        .unwrap();
    let v = c
        .validate_exported_authenticator(Some(&request), &auth)
        .unwrap();
    v.verify(&ca.anchors(), &Purpose::server("other.example"), None)
        .unwrap();
    // The server asks the client; a tampered answer is refused.
    let request = s.exported_authenticator_request(None).unwrap();
    let auth = c
        .exported_authenticator(&request, Some(&ca.client()))
        .unwrap();
    let mut bad = auth.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert_eq!(
        s.validate_exported_authenticator(&request, &bad)
            .unwrap_err()
            .kind(),
        ErrorKind::Protocol
    );
    assert!(matches!(
        s.validate_exported_authenticator(&request, &auth).unwrap(),
        ExportedAuthenticator::Certificate { .. }
    ));
    // Spontaneous server authenticator; a client never sends one.
    let auth = s.exported_authenticator(None, Some(&other)).unwrap();
    assert!(c.validate_exported_authenticator(None, &auth).is_ok());
    let own = c.exported_authenticator_request(None).unwrap();
    assert!(c.exported_authenticator(&own, Some(&ca.client())).is_err());
}

// ----- OpenSSL interoperability (DTLS 1.2) -----

mod interop {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{SocketAddr, UdpSocket};
    use std::path::PathBuf;
    use std::process::{Child, Command, Stdio};

    fn have_openssl() -> bool {
        Command::new("openssl")
            .arg("version")
            .output()
            .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).starts_with("OpenSSL 4"))
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "opentls-facade-dtls-{tag}-{}-{:?}",
                std::process::id(),
                Instant::now()
            ));
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn write(&self, name: &str, data: &str) -> PathBuf {
            let p = self.0.join(name);
            std::fs::write(&p, data).unwrap();
            p
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct Proc(Child);

    impl Drop for Proc {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// Either side, driven over a UDP socket.
    trait Side {
        fn take(&mut self, now: Instant) -> Vec<Vec<u8>>;
        fn feed(&mut self, now: Instant, d: &[u8]) -> opentls::Result<()>;
        fn timeout(&mut self, now: Instant) -> opentls::Result<()>;
        fn closed(&self) -> bool;
    }

    macro_rules! side {
        ($t:ty) => {
            impl Side for $t {
                fn take(&mut self, now: Instant) -> Vec<Vec<u8>> {
                    self.take_datagrams(now)
                }
                fn feed(&mut self, now: Instant, d: &[u8]) -> opentls::Result<()> {
                    self.read_datagram(now, d)
                }
                fn timeout(&mut self, now: Instant) -> opentls::Result<()> {
                    self.handle_timeout(now)
                }
                fn closed(&self) -> bool {
                    self.is_closed()
                }
            }
        };
    }
    side!(DtlsClientConnection);
    side!(DtlsServerConnection);

    fn pump<S: Side>(
        c: &mut S,
        sock: &UdpSocket,
        peer: Option<SocketAddr>,
        limit: Duration,
        mut done: impl FnMut(&mut S) -> bool,
    ) {
        let start = Instant::now();
        let mut rx = [0u8; 2048];
        while start.elapsed() < limit {
            c.timeout(Instant::now()).unwrap();
            for d in c.take(Instant::now()) {
                match peer {
                    Some(p) => sock.send_to(&d, p).unwrap(),
                    None => sock.send(&d).unwrap(),
                };
            }
            if done(c) || c.closed() {
                return;
            }
            sock.set_read_timeout(Some(Duration::from_millis(50)))
                .unwrap();
            if let Ok(n) = sock.recv(&mut rx) {
                c.feed(Instant::now(), &rx[..n]).unwrap();
            }
        }
    }

    #[test]
    fn hardened_dtls12_with_openssl() {
        if !have_openssl() {
            eprintln!("openssl 4.x absent: test skipped");
            return;
        }
        let ca = Ca::new("DTLS interop CA");
        let dir = TempDir::new("dtls12");
        let pem = ca.issue(&format!("DNS:{HOST}"), "serverAuth");
        let cert = dir.write("cert.pem", &pem.chain);
        let key = dir.write("key.pem", &pem.key);
        let ca_pem = dir.write("ca.pem", &ca.pem());
        let both = ProtocolVersions::Tls13AndHardenedTls12;

        // Façade client ↔ s_server -dtls1_2 -listen (cookie).
        let port = UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut srv = Proc(
            Command::new("openssl")
                .args(["s_server", "-quiet", "-dtls1_2", "-listen", "-naccept", "1"])
                .arg("-accept")
                .arg(format!("127.0.0.1:{port}"))
                .arg("-cert")
                .arg(&cert)
                .arg("-key")
                .arg(&key)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        std::thread::sleep(Duration::from_millis(300));
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.connect(("127.0.0.1", port)).unwrap();
        let cc = ClientConfig::builder()
            .trust_anchors(ca.anchors())
            .protocol_versions(both)
            .build()
            .unwrap();
        let mut c = DtlsClientConnection::new_hardened_dtls12(&cc, HOST, Instant::now()).unwrap();
        pump(&mut c, &sock, None, Duration::from_secs(10), |c| {
            c.is_established()
        });
        assert!(c.is_established());
        assert_eq!(c.protocol_version(), Some(ProtocolVersion::Dtls12));
        c.send(b"DTLS-FACADE\n").unwrap();
        pump(&mut c, &sock, None, Duration::from_millis(500), |_| false);
        let _ = srv.0.kill();
        let mut out = String::new();
        srv.0
            .stdout
            .take()
            .unwrap()
            .read_to_string(&mut out)
            .unwrap();
        assert!(out.contains("DTLS-FACADE"), "{out:?}");

        // s_client -dtls1_2 ↔ façade server (cookie).
        let sc = ServerConfig::builder(ca.server())
            .protocol_versions(both)
            .build()
            .unwrap();
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = sock.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let mut rx = [0u8; 2048];
            sock.set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let (n, peer) = sock.recv_from(&mut rx).unwrap();
            let mut s = DtlsServerConnection::new(&sc);
            s.read_datagram(Instant::now(), &rx[..n]).unwrap();
            let mut got = Vec::new();
            pump(&mut s, &sock, Some(peer), Duration::from_secs(10), |s| {
                while let Some(d) = s.recv() {
                    got.extend_from_slice(&d);
                }
                got.ends_with(b"\n")
            });
            let version = s.protocol_version();
            s.send(b"pong\n").unwrap();
            pump(
                &mut s,
                &sock,
                Some(peer),
                Duration::from_millis(500),
                |_| false,
            );
            (got, version)
        });
        let mut child = Proc(
            Command::new("openssl")
                .args(["s_client", "-quiet", "-dtls1_2", "-verify_return_error"])
                .args(["-servername", HOST, "-verify_hostname", HOST])
                .arg("-connect")
                .arg(format!("127.0.0.1:{port}"))
                .arg("-CAfile")
                .arg(&ca_pem)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let mut stdin = child.0.stdin.take().unwrap();
        std::thread::sleep(Duration::from_millis(500));
        stdin.write_all(b"ping\n").unwrap();
        let mut stdout = child.0.stdout.take().unwrap();
        let mut buf = [0u8; 64];
        let mut out = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !out.ends_with(b"pong\n") && Instant::now() < deadline {
            match stdout.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
            }
        }
        drop(stdin);
        assert!(
            out.ends_with(b"pong\n"),
            "{:?}",
            String::from_utf8_lossy(&out)
        );
        let (got, version) = server.join().unwrap();
        assert_eq!(got, b"ping\n");
        assert_eq!(version, Some(ProtocolVersion::Dtls12));
    }
}

// ----- Diagnostics: ConnectionInfo, audit hook, profiles -----

mod diagnostics {
    use super::*;
    use opentls::{ConnectionInfo, KeyExchangeGroup, PeerIdentity, SecurityProfile};
    use std::sync::{Arc, Mutex};

    type Seen = Arc<Mutex<Vec<ConnectionInfo>>>;

    fn hook(seen: &Seen) -> impl Fn(&ConnectionInfo) + Send + Sync + 'static {
        let seen = Arc::clone(seen);
        move |i: &ConnectionInfo| seen.lock().unwrap().push(i.clone())
    }

    #[test]
    fn dtls_info_and_audit_hook() {
        let ca = Ca::new("DTLS CA");
        let (cs, ss): (Seen, Seen) = (Seen::default(), Seen::default());
        let cc = ClientConfig::builder()
            .trust_anchors(ca.anchors())
            .alpn_protocols(["coap"])
            .security_profile(SecurityProfile::PostQuantumHybrid)
            .audit_hook(hook(&cs))
            .build()
            .unwrap();
        let sc = ServerConfig::builder(ca.server())
            .alpn_protocols(["coap"])
            .audit_hook(hook(&ss))
            .build()
            .unwrap();
        let mut net = Net::pair(&cc, &sc);
        assert!(!net.c.info().is_handshake_complete());
        net.run(10);
        assert!(net.established(), "{:?} {:?}", net.ec, net.es);
        net.c.send(b"more").unwrap();
        net.exchange();
        let info = net.c.info();
        assert!(info.is_handshake_complete());
        assert_eq!(info.protocol_version(), Some(ProtocolVersion::Dtls13));
        assert!(info.is_post_quantum());
        assert_eq!(info.alpn_protocol(), Some(&b"coap"[..]));
        assert_eq!(info.security_profile(), SecurityProfile::PostQuantumHybrid);
        assert!(matches!(info.peer_identity(), PeerIdentity::Certificates(c) if c.len() == 1));
        assert_eq!(net.s.info().peer_identity(), &PeerIdentity::None);
        // Each hook called exactly once, with the completed handshake.
        let cs = cs.lock().unwrap();
        let ss = ss.lock().unwrap();
        assert_eq!((cs.len(), ss.len()), (1, 1));
        assert_eq!(cs[0], info);
        assert!(ss[0].is_handshake_complete());
    }

    #[test]
    fn dtls_profile_not_met_is_policy_error() {
        let ca = Ca::new("DTLS CA");
        let cc = ClientConfig::builder()
            .trust_anchors(ca.anchors())
            .security_profile(SecurityProfile::PostQuantumHybrid)
            .build()
            .unwrap();
        let sc = ServerConfig::builder(ca.server())
            .key_exchange_groups(&[KeyExchangeGroup::X25519])
            .build()
            .unwrap();
        let mut net = Net::pair(&cc, &sc);
        net.run(10);
        assert!(!net.established());
        let e = net.ec.or(net.es).unwrap();
        assert_eq!(e.kind(), ErrorKind::Policy, "{e}");
    }

    #[test]
    fn quic_info_and_audit_hook() {
        let ca = Ca::new("QUIC CA");
        let (cs, ss): (Seen, Seen) = (Seen::default(), Seen::default());
        let cc = ClientConfig::builder()
            .trust_anchors(ca.anchors())
            .alpn_protocols(["h3"])
            .audit_hook(hook(&cs))
            .build()
            .unwrap();
        let sc = ServerConfig::builder(ca.server())
            .alpn_protocols(["h3"])
            .security_profile(SecurityProfile::PostQuantumHybrid)
            .audit_hook(hook(&ss))
            .build()
            .unwrap();
        let mut c = QuicTlsClient::new(&cc, HOST, CTP).unwrap();
        let mut s = QuicTlsServer::new(&sc, STP).unwrap();
        let (mut ck, mut sk) = (Collected::default(), Collected::default());
        let (rc, rs) = quic_pump(&mut c, &mut s, &mut ck, &mut sk);
        rc.unwrap();
        rs.unwrap();
        let info = s.info();
        assert!(info.is_handshake_complete() && info.is_post_quantum());
        assert_eq!(info.protocol_version(), Some(ProtocolVersion::Tls13));
        assert_eq!(info.alpn_protocol(), Some(&b"h3"[..]));
        assert_eq!(info.security_profile(), SecurityProfile::PostQuantumHybrid);
        assert!(c.info().peer_identity().end_entity().is_some());
        assert_eq!(cs.lock().unwrap().len(), 1);
        assert_eq!(ss.lock().unwrap().len(), 1);
    }
}

// ----- DTLS server start: forged first datagrams do not pin the object -----

/// Garbage, stray records and a lone non-ClientHello handshake record
/// before the real ClientHello are ignored: the client then connects.
#[test]
fn dtls_server_ignores_garbage_before_client_hello() {
    let ca = Ca::new("DTLS CA");
    let cc = client_config(&ca, ProtocolVersions::Tls13Only);
    let sc = server_config(&ca, ProtocolVersions::Tls13Only);
    let now = Instant::now();
    let mut s = DtlsServerConnection::new(&sc);
    for junk in [
        &b""[..],
        &[0u8; 40][..],
        &[0x17, 0xfe, 0xfd, 0, 1, 0, 0, 0, 0, 0, 1, 0, 2, 1, 2][..],
        // Handshake record, epoch 0, ServerHello type.
        &[22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2][..],
    ] {
        s.read_datagram(now, junk).unwrap();
        assert!(s.take_datagrams(now).is_empty());
        assert!(!s.hello_accepted());
    }
    let c = DtlsClientConnection::new(&cc, HOST, now).unwrap();
    let mut net = Net::new(c, s, now);
    net.run(10);
    assert!(net.established(), "{:?} {:?}", net.ec, net.es);
}

/// A spoofed DTLS 1.2 ClientHello (no cookie) does not pin a server that
/// also accepts DTLS 1.2: it only gets a stateless HelloVerifyRequest, and
/// the real DTLS 1.3 client then connects with DTLS 1.3.
#[test]
fn dtls_spoofed_dtls12_hello_does_not_pin_the_version() {
    let ca = Ca::new("DTLS CA");
    let both = ProtocolVersions::Tls13AndHardenedTls12;
    let cc = client_config(&ca, both);
    let sc = server_config(&ca, both);
    let now = Instant::now();
    let mut s = DtlsServerConnection::for_peer(&sc, "192.0.2.7:5684".parse().unwrap());
    let mut spoofer = DtlsClientConnection::new_hardened_dtls12(&cc, HOST, now).unwrap();
    for d in spoofer.take_datagrams(now) {
        s.read_datagram(now, &d).unwrap();
    }
    assert!(!s.hello_accepted());
    // The HelloVerifyRequest goes to the (spoofed) address; no state kept.
    assert!(!s.take_datagrams(now).is_empty());
    assert!(s.next_timeout().is_none());
    let c = DtlsClientConnection::new(&cc, HOST, now).unwrap();
    let mut net = Net::new(c, s, now);
    net.run(10);
    assert!(net.established(), "{:?} {:?}", net.ec, net.es);
    assert_eq!(net.s.protocol_version(), Some(ProtocolVersion::Dtls13));
}

/// Same with a real DTLS 1.2 client after the spoofed DTLS 1.2 hello: the
/// cookie exchange restarts statelessly and the client connects.
#[test]
fn dtls_spoofed_dtls12_hello_then_real_dtls12_client() {
    let ca = Ca::new("DTLS CA");
    let both = ProtocolVersions::Tls13AndHardenedTls12;
    let cc = client_config(&ca, both);
    let sc = server_config(&ca, both);
    let now = Instant::now();
    let mut s = DtlsServerConnection::new(&sc);
    let mut spoofer = DtlsClientConnection::new_hardened_dtls12(&cc, HOST, now).unwrap();
    for d in spoofer.take_datagrams(now) {
        s.read_datagram(now, &d).unwrap();
    }
    let _ = s.take_datagrams(now);
    let c = DtlsClientConnection::new_hardened_dtls12(&cc, HOST, now).unwrap();
    let mut net = Net::new(c, s, now);
    net.run(10);
    assert!(net.established(), "{:?} {:?}", net.ec, net.es);
    assert_eq!(net.s.protocol_version(), Some(ProtocolVersion::Dtls12));
}

/// A spoofed DTLS 1.3 ClientHello first, then the real client: the real
/// client connects (a fresh hello replaces the pending pre-cookie state).
#[test]
fn dtls_spoofed_dtls13_hello_then_real_client() {
    let ca = Ca::new("DTLS CA");
    let cc = client_config(&ca, ProtocolVersions::Tls13Only);
    let sc = server_config(&ca, ProtocolVersions::Tls13Only);
    let now = Instant::now();
    let mut s = DtlsServerConnection::new(&sc);
    let mut spoofer = DtlsClientConnection::new(&cc, HOST, now).unwrap();
    for d in spoofer.take_datagrams(now) {
        s.read_datagram(now, &d).unwrap();
    }
    let _ = s.take_datagrams(now);
    assert!(!s.hello_accepted());
    let c = DtlsClientConnection::new(&cc, HOST, now).unwrap();
    let mut net = Net::new(c, s, now);
    net.run(10);
    assert!(net.established(), "{:?} {:?}", net.ec, net.es);
}

/// DTLS settings: datagram size and retransmission timer within bounds,
/// refused outside them.
#[test]
fn dtls_settings_bounds_and_effect() {
    let ca = Ca::new("DTLS CA");
    let refused = |b: opentls::ClientConfigBuilder| {
        assert_eq!(b.build().unwrap_err().kind(), ErrorKind::Config);
    };
    let base = || ClientConfig::builder().trust_anchors(ca.anchors());
    refused(base().dtls_max_datagram_size(255));
    refused(base().dtls_max_datagram_size(16_385));
    refused(base().dtls_retransmission_timeout(Duration::from_millis(99), Duration::from_secs(1)));
    refused(base().dtls_retransmission_timeout(Duration::from_secs(11), Duration::from_secs(20)));
    refused(base().dtls_retransmission_timeout(Duration::from_secs(2), Duration::from_secs(1)));
    refused(base().dtls_retransmission_timeout(Duration::from_secs(1), Duration::from_secs(121)));
    assert_eq!(
        ServerConfig::builder(ca.server())
            .dtls_max_datagram_size(100)
            .build()
            .unwrap_err()
            .kind(),
        ErrorKind::Config
    );
    // Small datagrams and a short first delay: the handshake still
    // completes, every datagram fits, and the first retransmission is due
    // after 200 ms.
    let cc = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .alpn_protocols(["coap"])
        .dtls_max_datagram_size(512)
        .dtls_retransmission_timeout(Duration::from_millis(200), Duration::from_secs(2))
        .build()
        .unwrap();
    let sc = ServerConfig::builder(ca.server())
        .alpn_protocols(["coap"])
        .dtls_max_datagram_size(512)
        .build()
        .unwrap();
    let now = Instant::now();
    let mut c = DtlsClientConnection::new(&cc, HOST, now).unwrap();
    let first = c.take_datagrams(now);
    assert!(first.len() > 1 && first.iter().all(|d| d.len() <= 512));
    assert_eq!(c.next_timeout(), Some(now + Duration::from_millis(200)));
    let mut s = DtlsServerConnection::new(&sc);
    for d in &first {
        s.read_datagram(now, d).unwrap();
    }
    let mut net = Net::new(c, s, now);
    net.run(10);
    assert!(net.established(), "{:?} {:?}", net.ec, net.es);
}

// ----- QUIC: 0-RTT and transport parameters chosen on receipt -----

fn quic_early_configs(ca: &Ca) -> (ClientConfig, ServerConfig) {
    let cc = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .alpn_protocols(["h3"])
        .enable_early_data()
        .build()
        .unwrap();
    let sc = ServerConfig::builder(ca.server())
        .alpn_protocols(["h3"])
        .early_data(16_384)
        .build()
        .unwrap();
    (cc, sc)
}

/// 0-RTT through the façade: equal secrets on both sides when the server's
/// transport parameters are unchanged, refused when they changed.
#[test]
fn quic_zero_rtt() {
    use opentls::EarlyDataStatus;
    let ca = Ca::new("QUIC CA");
    let (cc, sc) = quic_early_configs(&ca);
    let mut c = QuicTlsClient::new(&cc, HOST, CTP).unwrap();
    let mut s = QuicTlsServer::new(&sc, STP).unwrap();
    assert!(c.keys(EncryptionLevel::ZeroRtt).is_none());
    let (mut ck, mut sk) = (Collected::default(), Collected::default());
    let (rc, rs) = quic_pump(&mut c, &mut s, &mut ck, &mut sk);
    rc.unwrap();
    rs.unwrap();
    let mut sessions = c.take_sessions();
    assert!(sessions.len() >= 2);
    assert_eq!(sessions[0].quic_transport_parameters(), Some(STP));
    // No handshake data at the 0-RTT level.
    assert_eq!(
        s.read_handshake(EncryptionLevel::ZeroRtt, b"x")
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );

    for (stp, accepted) in [(STP, true), (&b"\x03\x02\x45\xc1"[..], false)] {
        let mut c = QuicTlsClient::resume(&cc, HOST, CTP, sessions.pop().unwrap()).unwrap();
        let ck0 = c.keys(EncryptionLevel::ZeroRtt).expect("0-RTT offered");
        assert!(ck0.write_secret().is_some() && ck0.read_secret().is_none());
        assert_eq!(ck0.level(), EncryptionLevel::ZeroRtt);
        assert!(c.keys(EncryptionLevel::ZeroRtt).is_none());
        let mut s = QuicTlsServer::new(&sc, stp).unwrap();
        let (mut ck, mut sk) = (Collected::default(), Collected::default());
        let (rc, rs) = quic_pump(&mut c, &mut s, &mut ck, &mut sk);
        rc.unwrap();
        rs.unwrap();
        assert!(c.is_resumed());
        let sk0 = s.keys(EncryptionLevel::ZeroRtt);
        if accepted {
            assert_eq!(c.info().early_data_status(), EarlyDataStatus::Accepted);
            let sk0 = sk0.unwrap();
            assert!(sk0.write_secret().is_none());
            assert_eq!(sk0.read_secret(), ck0.write_secret());
            assert_eq!(sk0.cipher_suite(), ck0.cipher_suite());
        } else {
            assert_eq!(c.info().early_data_status(), EarlyDataStatus::Rejected);
            assert!(sk0.is_none());
        }
    }
    // Without early data in the client configuration: no 0-RTT offered.
    let (plain, _) = quic_configs(&ca, &["h3"], &["h3"]);
    let mut c = QuicTlsClient::new(&cc, HOST, CTP).unwrap();
    let mut s = QuicTlsServer::new(&sc, STP).unwrap();
    let (mut ck, mut sk) = (Collected::default(), Collected::default());
    let _ = quic_pump(&mut c, &mut s, &mut ck, &mut sk);
    let session = c.take_sessions().remove(0);
    let mut c = QuicTlsClient::resume(&plain, HOST, CTP, session).unwrap();
    assert!(c.keys(EncryptionLevel::ZeroRtt).is_none());
}

/// Server transport parameters chosen from the client's; refusal by the
/// application; 0-RTT context of a responder server.
#[test]
fn quic_transport_parameters_responder() {
    let ca = Ca::new("QUIC CA");
    let (cc, sc) = quic_early_configs(&ca);
    let echo = |client: &[u8]| -> Option<Vec<u8>> {
        (client.first() != Some(&0xff)).then(|| [STP, client].concat())
    };
    let mut c = QuicTlsClient::new(&cc, HOST, CTP).unwrap();
    let mut s = QuicTlsServer::with_responder(&sc, b"limits-v1", echo).unwrap();
    assert!(s.local_transport_parameters().is_empty());
    let (mut ck, mut sk) = (Collected::default(), Collected::default());
    let (rc, rs) = quic_pump(&mut c, &mut s, &mut ck, &mut sk);
    rc.unwrap();
    rs.unwrap();
    let expected = [STP, CTP].concat();
    assert_eq!(s.local_transport_parameters(), &expected[..]);
    assert_eq!(c.peer_transport_parameters(), Some(&expected[..]));
    // 0-RTT accepted by a responder server with the same context only.
    let mut sessions = c.take_sessions();
    for (context, accepted) in [(&b"limits-v1"[..], true), (&b"limits-v2"[..], false)] {
        let mut c = QuicTlsClient::resume(&cc, HOST, CTP, sessions.pop().unwrap()).unwrap();
        let mut s = QuicTlsServer::with_responder(&sc, context, echo).unwrap();
        let (mut ck, mut sk) = (Collected::default(), Collected::default());
        let (rc, rs) = quic_pump(&mut c, &mut s, &mut ck, &mut sk);
        rc.unwrap();
        rs.unwrap();
        assert_eq!(s.keys(EncryptionLevel::ZeroRtt).is_some(), accepted);
    }
    // Refusal: illegal_parameter (47), CRYPTO_ERROR 0x012f.
    let mut c = QuicTlsClient::new(&cc, HOST, b"\xff\x00").unwrap();
    let mut s = QuicTlsServer::with_responder(&sc, b"", echo).unwrap();
    let (mut ck, mut sk) = (Collected::default(), Collected::default());
    let (_, rs) = quic_pump(&mut c, &mut s, &mut ck, &mut sk);
    assert!(rs.is_err());
    assert_eq!(s.crypto_error_code(), Some(0x0100 + 47));
    // Context too long.
    assert_eq!(
        QuicTlsServer::with_responder(&sc, &[0u8; 4097], echo)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
}

/// A server bound to its peer's address with small datagrams on both
/// sides (fragmented ClientHello) completes the handshake.
#[test]
fn dtls_for_peer_with_small_datagrams() {
    let ca = Ca::new("DTLS CA");
    let cc = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .alpn_protocols(["coap"])
        .dtls_max_datagram_size(600)
        .build()
        .unwrap();
    let sc = ServerConfig::builder(ca.server())
        .alpn_protocols(["coap"])
        .dtls_max_datagram_size(600)
        .build()
        .unwrap();
    let now = Instant::now();
    let c = DtlsClientConnection::new(&cc, HOST, now).unwrap();
    let mut s = DtlsServerConnection::for_peer(&sc, "[2001:db8::1]:5684".parse().unwrap());
    s.read_datagram(now, b"garbage").unwrap();
    let mut net = Net::new(c, s, now);
    // With fragmented flights the core may need a retransmission timer
    // to finish (run fires them).
    net.run(10);
    assert!(net.established(), "{:?} {:?}", net.ec, net.es);
}
