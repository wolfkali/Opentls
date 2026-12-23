//! `max_fragment_length` (RFC 6066 §4) between the OpenTLS client and
//! server, in TLS 1.3 and TLS 1.2: negotiation, fragmentation in both
//! directions, precedence of `record_size_limit` (RFC 8449 §5), and
//! refusal of a tampered code.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

mod common;

use common::{Ca, Kind, pump};
use std::sync::Arc;
use tls_proto::alert::AlertDescription;
use tls_proto::client::ClientConnection;
use tls_proto::config::{ClientConfig, MaxFragmentLength, ServerConfig};
use tls_proto::server::ServerConnection;
use tls_proto::sign::SingleCert;
use tls_proto::suites::ProtocolVersion;
use tls_proto::verify::WebPkiVerifier;

const HOST: &str = "serveur.example";
const ALL: [MaxFragmentLength; 4] = [
    MaxFragmentLength::L512,
    MaxFragmentLength::L1024,
    MaxFragmentLength::L2048,
    MaxFragmentLength::L4096,
];

fn configs(ca: &Ca, version: ProtocolVersion) -> (ClientConfig, ServerConfig) {
    let cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let client = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())))
        .with_protocol_versions(&[version])
        .unwrap();
    let server = ServerConfig::new(Arc::new(SingleCert(cert)))
        .with_protocol_versions(&[version])
        .unwrap();
    (client, server)
}

/// Lengths of the TLS records of `wire`.
fn record_lens(mut wire: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    while wire.len() >= 5 {
        let n = usize::from(u16::from_be_bytes([wire[3], wire[4]]));
        out.push(n);
        wire = &wire[5 + n..];
    }
    out
}

/// AEAD overhead of a record (AES-GCM; TLS 1.3 inner type, TLS 1.2
/// explicit nonce).
const fn overhead(version: ProtocolVersion) -> usize {
    match version {
        ProtocolVersion::Tls13 => 1 + 16,
        _ => 8 + 16,
    }
}

/// `len` bytes each way; returns the record lengths (client to server,
/// server to client).
fn transfer(c: &mut ClientConnection, s: &mut ServerConnection, len: usize) -> [Vec<usize>; 2] {
    let mut buf = vec![0u8; len + 1];
    c.send(&vec![1; len]).unwrap();
    let wire = c.take_tls();
    let up = record_lens(&wire);
    s.read_tls(&wire);
    s.process().unwrap();
    assert_eq!(s.recv(&mut buf), len);
    s.send(&vec![2; len]).unwrap();
    let wire = s.take_tls();
    let down = record_lens(&wire);
    c.read_tls(&wire);
    c.process().unwrap();
    assert_eq!(c.recv(&mut buf), len);
    [up, down]
}

#[test]
fn negotiated_for_each_code() {
    let ca = Ca::new("Test CA");
    for version in [ProtocolVersion::Tls13, ProtocolVersion::Tls12] {
        for l in ALL {
            let (cc, sc) = configs(&ca, version);
            let cc = cc.with_max_fragment_length(l);
            let mut c = ClientConnection::new(Arc::new(cc), HOST).unwrap();
            let mut s = ServerConnection::new(Arc::new(sc));
            let (rc, rs) = pump(&mut c, &mut s);
            rc.unwrap();
            rs.unwrap();
            assert_eq!(c.max_fragment_length(), Some(l));
            assert_eq!(s.max_fragment_length(), Some(l));
            let full = l.bytes() + overhead(version);
            let last = 5000 % l.bytes() + overhead(version);
            for lens in transfer(&mut c, &mut s, 5000) {
                assert_eq!(lens.len(), 5000_usize.div_ceil(l.bytes()));
                assert!(lens[..lens.len() - 1].iter().all(|&n| n == full));
                assert_eq!(lens[lens.len() - 1], last);
            }
        }
    }
}

#[test]
fn not_requested_keeps_full_records() {
    let ca = Ca::new("Test CA");
    for version in [ProtocolVersion::Tls13, ProtocolVersion::Tls12] {
        let (cc, sc) = configs(&ca, version);
        let mut c = ClientConnection::new(Arc::new(cc), HOST).unwrap();
        let mut s = ServerConnection::new(Arc::new(sc));
        let (rc, rs) = pump(&mut c, &mut s);
        rc.unwrap();
        rs.unwrap();
        assert_eq!(c.max_fragment_length(), None);
        assert_eq!(s.max_fragment_length(), None);
        for lens in transfer(&mut c, &mut s, 5000) {
            assert_eq!(lens, [5000 + overhead(version)]);
        }
    }
}

/// RFC 8449 §5: with both extensions offered, the server uses
/// `record_size_limit` and ignores `max_fragment_length`.
#[test]
fn record_size_limit_takes_precedence() {
    let ca = Ca::new("Test CA");
    for version in [ProtocolVersion::Tls13, ProtocolVersion::Tls12] {
        let (cc, sc) = configs(&ca, version);
        let cc = cc
            .with_max_fragment_length(MaxFragmentLength::L512)
            .with_record_size_limit(1024)
            .unwrap();
        let mut c = ClientConnection::new(Arc::new(cc), HOST).unwrap();
        let mut s = ServerConnection::new(Arc::new(sc));
        let (rc, rs) = pump(&mut c, &mut s);
        rc.unwrap();
        rs.unwrap();
        assert_eq!(c.max_fragment_length(), None);
        assert_eq!(s.max_fragment_length(), None);
        let [_, down] = transfer(&mut c, &mut s, 5000);
        // TLS 1.3 counts the inner content type in the limit.
        let frag = if version == ProtocolVersion::Tls13 {
            1023
        } else {
            1024
        };
        assert!(down.iter().all(|&n| n <= frag + overhead(version)));
        assert!(down.len() >= 5000 / frag);
    }
}

/// Handshake where the first record carrying `msg_type` in clear and
/// matching `find` is patched by `patch`.
fn tampered(
    version: ProtocolVersion,
    from_client: bool,
    find: &[u8],
    patch: &[u8],
) -> (tls_proto::Error, tls_proto::Error) {
    let ca = Ca::new("Test CA");
    let (cc, sc) = configs(&ca, version);
    let cc = cc.with_max_fragment_length(MaxFragmentLength::L512);
    let mut c = ClientConnection::new(Arc::new(cc), HOST).unwrap();
    let mut s = ServerConnection::new(Arc::new(sc));
    let mut done = false;
    let (mut ec, mut es) = (None, None);
    for _ in 0..16 {
        let mut up = c.take_tls();
        if from_client && !done {
            done = replace(&mut up, find, patch);
        }
        s.read_tls(&up);
        if let Err(e) = s.process() {
            es.get_or_insert(e);
        }
        let mut down = s.take_tls();
        if !from_client && !done {
            done = replace(&mut down, find, patch);
        }
        c.read_tls(&down);
        if let Err(e) = c.process() {
            ec.get_or_insert(e);
        }
        if ec.is_some() && es.is_some() {
            break;
        }
    }
    assert!(done, "pattern not found");
    (ec.unwrap(), es.unwrap())
}

fn replace(buf: &mut [u8], find: &[u8], patch: &[u8]) -> bool {
    match buf.windows(find.len()).position(|w| w == find) {
        Some(i) => {
            buf[i..i + patch.len()].copy_from_slice(patch);
            true
        }
        None => false,
    }
}

/// Invalid code in the `ClientHello`: `illegal_parameter` from the server.
#[test]
fn invalid_requested_code_refused() {
    for version in [ProtocolVersion::Tls13, ProtocolVersion::Tls12] {
        let (ec, es) = tampered(version, true, &[0, 1, 0, 1, 1], &[0, 1, 0, 1, 5]);
        assert_eq!(es.alert(), Some(AlertDescription::IllegalParameter));
        assert!(matches!(
            ec,
            tls_proto::Error::AlertReceived(AlertDescription::IllegalParameter)
        ));
    }
}

/// TLS 1.2 `ServerHello` (in clear) echoing another code:
/// `illegal_parameter` from the client.
#[test]
fn other_echoed_code_refused() {
    let (ec, es) = tampered(
        ProtocolVersion::Tls12,
        false,
        &[0, 1, 0, 1, 1],
        &[0, 1, 0, 1, 2],
    );
    assert_eq!(ec.alert(), Some(AlertDescription::IllegalParameter));
    assert!(matches!(
        es,
        tls_proto::Error::AlertReceived(AlertDescription::IllegalParameter)
    ));
}

#[test]
fn codes_round_trip() {
    for l in ALL {
        assert_eq!(MaxFragmentLength::from_code(l.code()), Some(l));
        assert_eq!(l.bytes(), 256 << l.code());
    }
    assert_eq!(MaxFragmentLength::from_code(0), None);
    assert_eq!(MaxFragmentLength::from_code(5), None);
}
