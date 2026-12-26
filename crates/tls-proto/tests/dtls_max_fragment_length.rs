//! `max_fragment_length` (RFC 6066 §4) and `record_size_limit` (RFC 8449)
//! in DTLS 1.3 and DTLS 1.2, in memory: negotiation, every record of every
//! datagram (handshake fragments included) within the negotiated length,
//! MTU and limit combined, `send` refusing larger data, precedence of
//! `record_size_limit` (RFC 8449 §5), and a client without the request.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

mod common;

use common::{Ca, Kind};
use std::sync::Arc;
use std::time::Instant;
use tls_proto::config::{ClientConfig, MaxFragmentLength, ServerConfig};
use tls_proto::dtls::{DtlsConfig, DtlsConnection, DtlsVersion};
use tls_proto::sign::SingleCert;
use tls_proto::suites::ProtocolVersion;
use tls_proto::verify::WebPkiVerifier;

const HOST: &str = "serveur.example";

/// Configurations for `version`, with a server certificate of `kind`
/// (large enough to need several 512-byte fragments).
fn configs(ca: &Ca, version: DtlsVersion, kind: Kind) -> (ClientConfig, ServerConfig) {
    let cert = ca.certified(kind, &format!("DNS:{HOST}"), "serverAuth");
    let v = match version {
        DtlsVersion::Dtls13 => ProtocolVersion::Tls13,
        DtlsVersion::Dtls12 => ProtocolVersion::Tls12,
    };
    let client = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())))
        .with_protocol_versions(&[v])
        .unwrap();
    let server = ServerConfig::new(Arc::new(SingleCert(cert)))
        .with_protocol_versions(&[v])
        .unwrap();
    (client, server)
}

/// Record kind and length of each record of `datagram`: `(protected,
/// length of the record body)` (no connection ID).
fn records(mut d: &[u8]) -> Vec<(bool, usize)> {
    let mut out = Vec::new();
    while !d.is_empty() {
        let first = d[0];
        if first & 0xe0 == 0x20 {
            // DTLS 1.3 unified header: S (16-bit number), L (length).
            assert!(first & 0x04 != 0, "length always present");
            let seq = if first & 0x08 != 0 { 2 } else { 1 };
            let at = 1 + seq;
            let n = usize::from(u16::from_be_bytes([d[at], d[at + 1]]));
            out.push((true, n));
            d = &d[at + 2 + n..];
        } else {
            let epoch = u16::from_be_bytes([d[3], d[4]]);
            let n = usize::from(u16::from_be_bytes([d[11], d[12]]));
            out.push((epoch != 0, n));
            d = &d[13 + n..];
        }
    }
    out
}

/// Datagram starting with a plaintext `ClientHello` fragment (handshake
/// type 1 right after the 13-byte record header).
fn is_client_hello(d: &[u8]) -> bool {
    d.first() == Some(&22) && d.get(3..5) == Some(&[0, 0][..]) && d.get(13) == Some(&1)
}

/// In-memory exchange; returns every datagram sent by the client and by
/// the server.
struct Pair {
    c: DtlsConnection,
    s: DtlsConnection,
    now: Instant,
    from_c: Vec<Vec<u8>>,
    from_s: Vec<Vec<u8>>,
}

impl Pair {
    fn new(client: ClientConfig, server: ServerConfig, version: DtlsVersion, mtu: usize) -> Self {
        let now = Instant::now();
        let dtls = DtlsConfig {
            version,
            mtu,
            ..DtlsConfig::default()
        };
        let c = DtlsConnection::client(Arc::new(client), HOST, dtls.clone(), None, now).unwrap();
        let s = DtlsConnection::server(Arc::new(server), dtls, now).unwrap();
        Self {
            c,
            s,
            now,
            from_c: Vec::new(),
            from_s: Vec::new(),
        }
    }

    fn exchange(&mut self) {
        let mut buf = Vec::new();
        for _ in 0..100 {
            let mut moved = false;
            while self.c.poll_transmit(self.now, &mut buf).is_some() {
                moved = true;
                self.from_c.push(buf.clone());
                self.s.recv(self.now, &buf);
            }
            while self.s.poll_transmit(self.now, &mut buf).is_some() {
                moved = true;
                self.from_s.push(buf.clone());
                self.c.recv(self.now, &buf);
            }
            if !moved {
                break;
            }
        }
    }

    fn connect(&mut self) {
        for _ in 0..20 {
            self.exchange();
            if self.c.is_established() && self.s.is_established() {
                break;
            }
            // Timer-driven retransmission (as in `tests/dtls.rs`).
            let Some(t) = [self.c.timeout(), self.s.timeout()]
                .into_iter()
                .flatten()
                .min()
            else {
                break;
            };
            self.now = self.now.max(t);
            self.c.handle_timeout(self.now);
            self.s.handle_timeout(self.now);
        }
        assert!(
            self.c.is_established(),
            "client: {:?} {:?} server {:?} {:?} {} {}",
            self.c.state(),
            self.c.error(),
            self.s.state(),
            self.s.error(),
            self.from_c.len(),
            self.from_s.len()
        );
        assert!(self.s.is_established(), "server: {:?}", self.s.error());
    }

    /// Largest record body sent by each side, the client's `ClientHello`
    /// datagrams excepted (they precede the negotiation).
    fn largest(&self) -> (usize, usize) {
        let max = |ds: &[Vec<u8>]| {
            ds.iter()
                .filter(|d| !is_client_hello(d))
                .flat_map(|d| records(d))
                .map(|(_, n)| n)
                .max()
                .unwrap_or(0)
        };
        (max(&self.from_c), max(&self.from_s))
    }
}

/// Largest record body for `plaintext` bytes: plaintext + AEAD tag (+ the
/// DTLS 1.3 inner content type, + the DTLS 1.2 explicit nonce of AES-GCM).
const fn body_for(version: DtlsVersion, plaintext: usize) -> usize {
    match version {
        DtlsVersion::Dtls13 => plaintext + 1 + 16,
        DtlsVersion::Dtls12 => plaintext + 8 + 16,
    }
}

#[test]
fn negotiated_in_dtls13_and_dtls12() {
    let ca = Ca::new("DTLS CA");
    for (version, kind) in [
        (DtlsVersion::Dtls13, Kind::MlDsa65),
        (DtlsVersion::Dtls12, Kind::Rsa2048),
    ] {
        for l in [MaxFragmentLength::L512, MaxFragmentLength::L1024] {
            let (client, server) = configs(&ca, version, kind);
            let mut p = Pair::new(client.with_max_fragment_length(l), server, version, 1400);
            p.connect();
            assert_eq!(p.c.max_fragment_length(), Some(l), "{version:?}");
            assert_eq!(p.s.max_fragment_length(), Some(l), "{version:?}");
            // Every record after the ClientHello within the limit,
            // handshake fragments included.
            let (up, down) = p.largest();
            assert!(
                up <= body_for(version, l.bytes()),
                "{version:?} {l:?}: {up}"
            );
            assert!(
                down <= body_for(version, l.bytes()),
                "{version:?} {l:?}: {down}"
            );
            // The server certificate needed several fragments.
            let fragments = p.from_s.iter().flat_map(|d| records(d)).count();
            assert!(fragments > 3, "{version:?}: {fragments}");

            // Application data: one record per datagram, at most the limit.
            assert_eq!(p.c.max_send_size(), l.bytes());
            assert!(p.c.send(&vec![1; l.bytes() + 1]).is_err());
            assert!(p.s.send(&vec![1; l.bytes() + 1]).is_err());
            p.c.send(&vec![1; l.bytes()]).unwrap();
            p.s.send(&vec![2; l.bytes()]).unwrap();
            p.exchange();
            assert_eq!(p.s.recv_datagram().map(|d| d.len()), Some(l.bytes()));
            assert_eq!(p.c.recv_datagram().map(|d| d.len()), Some(l.bytes()));
            assert!(p.c.is_established() && p.s.is_established());
        }
    }
}

#[test]
fn mtu_smaller_than_the_limit_still_applies() {
    // MTU 400 below a 4096-byte limit: the MTU bounds the records.
    let ca = Ca::new("DTLS CA");
    for version in [DtlsVersion::Dtls13, DtlsVersion::Dtls12] {
        let (client, server) = configs(&ca, version, Kind::P256);
        let mut p = Pair::new(
            client.with_max_fragment_length(MaxFragmentLength::L4096),
            server,
            version,
            400,
        );
        p.connect();
        assert_eq!(p.c.max_fragment_length(), Some(MaxFragmentLength::L4096));
        assert!(p.from_s.iter().all(|d| d.len() <= 400));
        assert!(p.c.max_send_size() < 400);
        assert!(p.c.send(&[0; 400]).is_err());
    }
}

#[test]
fn not_requested_means_no_limit() {
    let ca = Ca::new("DTLS CA");
    for version in [DtlsVersion::Dtls13, DtlsVersion::Dtls12] {
        let (client, server) = configs(&ca, version, Kind::P256);
        let mut p = Pair::new(client, server, version, 1400);
        p.connect();
        assert_eq!(p.c.max_fragment_length(), None);
        assert_eq!(p.s.max_fragment_length(), None);
        p.c.send(&[0; 1200]).unwrap();
        p.exchange();
        assert_eq!(p.s.recv_datagram().map(|d| d.len()), Some(1200));
    }
}

#[test]
fn record_size_limit_takes_precedence() {
    // Both offered: the server answers record_size_limit only (RFC 8449
    // §5), whose value then bounds what the server sends.
    let ca = Ca::new("DTLS CA");
    for version in [DtlsVersion::Dtls13, DtlsVersion::Dtls12] {
        let (client, server) = configs(&ca, version, Kind::Rsa2048);
        let client = client
            .with_max_fragment_length(MaxFragmentLength::L1024)
            .with_record_size_limit(300)
            .unwrap();
        let mut p = Pair::new(client, server, version, 1400);
        p.connect();
        assert_eq!(p.c.max_fragment_length(), None, "{version:?}");
        assert_eq!(p.s.max_fragment_length(), None, "{version:?}");
        // DTLS 1.3: the inner content type counts (RFC 8449 §4).
        let plaintext = match version {
            DtlsVersion::Dtls13 => 299,
            DtlsVersion::Dtls12 => 300,
        };
        assert_eq!(p.s.max_send_size(), plaintext);
        assert!(p.s.send(&vec![0; plaintext + 1]).is_err());
        p.s.send(&vec![0; plaintext]).unwrap();
        p.exchange();
        assert_eq!(p.c.recv_datagram().map(|d| d.len()), Some(plaintext));
        // Protected server records within the client's limit.
        let protected = p
            .from_s
            .iter()
            .flat_map(|d| records(d))
            .filter(|(prot, _)| *prot)
            .map(|(_, n)| n)
            .max()
            .unwrap();
        assert!(
            protected <= body_for(version, plaintext),
            "{version:?}: {protected}"
        );
        // The client is not bound by the server (which advertised none).
        p.c.send(&[0; 1000]).unwrap();
    }
}
