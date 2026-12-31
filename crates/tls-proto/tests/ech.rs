//! Encrypted Client Hello (RFC 9849, decisions.md §1.20), in
//! memory: acceptance (the real name does not appear on the wire), refusal
//! with `retry_configs` then a new attempt, `HelloRetryRequest` accepted and
//! refused, GREASE, session resumption, server without an ECH key.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::type_complexity,
    missing_docs
)]

mod common;

use common::{Ca, Kind, pump};
use std::sync::Arc;
use tls_proto::alert::AlertDescription;
use tls_proto::client::ClientConnection;
use tls_proto::config::{ClientConfig, ServerConfig};
use tls_proto::ech::{EchKey, EchStatus};
use tls_proto::kx::NamedGroup;
use tls_proto::server::ServerConnection;
use tls_proto::sign::SingleCert;
use tls_proto::ticket::AeadTicketer;
use tls_proto::verify::WebPkiVerifier;

const HOST: &str = "secret.example";
const PUBLIC: &str = "public.example";

fn base(ca: &Ca) -> (ClientConfig, ServerConfig) {
    let cert = ca.certified(
        Kind::P256,
        &format!("DNS:{HOST},DNS:{PUBLIC}"),
        "serverAuth",
    );
    let client = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())))
        .with_alpn(&[b"h2"])
        .unwrap();
    let server = ServerConfig::new(Arc::new(SingleCert(cert)))
        .with_alpn(&[b"h2"])
        .unwrap();
    (client, server)
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Cipher suites of the `ClientHello` in a first flight (record header 5,
/// handshake header 4, version 2, random 32, session ID, suites).
fn offered_suites(flight: &[u8]) -> Vec<u16> {
    let sid = 5 + 4 + 2 + 32;
    let at = sid + 1 + usize::from(flight[sid]);
    let n = usize::from(u16::from_be_bytes([flight[at], flight[at + 1]]));
    flight[at + 2..at + 2 + n]
        .chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect()
}

/// Handshake; returns the connections, the results and the client's first
/// flight (to check what goes in plaintext).
fn handshake(
    cc: ClientConfig,
    sc: &Arc<ServerConfig>,
) -> (
    ClientConnection,
    ServerConnection,
    Result<(), tls_proto::Error>,
    Result<(), tls_proto::Error>,
    Vec<u8>,
) {
    let mut c = ClientConnection::new(Arc::new(cc), HOST).unwrap();
    let first = c.take_tls();
    let mut s = ServerConnection::new(Arc::clone(sc));
    s.read_tls(&first);
    let rs0 = s.process();
    let (rc, rs) = pump(&mut c, &mut s);
    (c, s, rc, rs0.and(rs), first)
}

fn exchange(c: &mut ClientConnection, s: &mut ServerConnection) {
    c.send(b"GET /").unwrap();
    let (rc, rs) = pump(c, s);
    rc.unwrap();
    rs.unwrap();
    let mut b = [0u8; 16];
    assert_eq!(s.recv(&mut b), 5);
}

#[test]
fn ech_accepted_hides_server_name() {
    let ca = Ca::new("ECH CA");
    let (cc, sc) = base(&ca);
    let key = EchKey::generate(7, PUBLIC).unwrap();
    let list = key.config_list().unwrap();
    let sc = Arc::new(sc.with_ech_keys(vec![key]));
    let (mut c, mut s, rc, rs, first) = handshake(cc.with_ech(&list).unwrap(), &sc);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.ech_status(), EchStatus::Accepted);
    assert_eq!(s.ech_status(), EchStatus::Accepted);
    // Inner ClientHello's random, ServerHello's with its confirmation.
    assert_eq!(c.client_random(), s.client_random());
    assert_eq!(c.server_random(), s.server_random());
    assert_eq!(s.server_name(), Some(HOST));
    assert_eq!(c.alpn_protocol(), Some(&b"h2"[..]));
    // Only the public name goes in plaintext.
    assert!(contains(&first, PUBLIC.as_bytes()));
    assert!(!contains(&first, HOST.as_bytes()));
    exchange(&mut c, &mut s);
}

#[test]
fn ech_rejected_then_retry_configs() {
    let ca = Ca::new("ECH CA");
    let (cc, sc) = base(&ca);
    let stale = EchKey::generate(1, PUBLIC).unwrap();
    let key = EchKey::generate(2, PUBLIC).unwrap();
    let current = key.config_list().unwrap();
    let sc = Arc::new(sc.with_ech_keys(vec![key]));
    // Stale configuration: refused, public name authenticated, ech_required.
    let (c, s, rc, _, _) = handshake(
        cc.clone().with_ech(&stale.config_list().unwrap()).unwrap(),
        &sc,
    );
    assert!(matches!(rc, Err(e) if e.alert() == Some(AlertDescription::EchRequired)));
    assert_eq!(c.ech_status(), EchStatus::Rejected);
    assert_eq!(s.ech_status(), EchStatus::Rejected);
    assert_eq!(s.server_name(), Some(PUBLIC));
    let retry = c.ech_retry_configs().unwrap().to_vec();
    assert_eq!(retry, current);
    // New attempt with the retry_configs: accepted.
    let (mut c, mut s, rc, rs, _) = handshake(cc.with_ech(&retry).unwrap(), &sc);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.ech_status(), EchStatus::Accepted);
    exchange(&mut c, &mut s);
}

#[test]
fn ech_with_hello_retry() {
    let ca = Ca::new("ECH CA");
    let (cc, sc) = base(&ca);
    let cc = cc
        .with_groups(
            &[NamedGroup::X25519, NamedGroup::Secp384r1],
            &[NamedGroup::X25519],
        )
        .unwrap();
    let sc = sc.with_groups(&[NamedGroup::Secp384r1]).unwrap();
    let key = EchKey::generate(3, PUBLIC).unwrap();
    let list = key.config_list().unwrap();
    let other = EchKey::generate(4, PUBLIC).unwrap().config_list().unwrap();
    let sc = Arc::new(sc.with_ech_keys(vec![key]));
    // Accepted at the HelloRetryRequest then at the ServerHello.
    let (mut c, mut s, rc, rs, _) = handshake(cc.clone().with_ech(&list).unwrap(), &sc);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.key_exchange_group(), Some(NamedGroup::Secp384r1));
    assert_eq!(c.ech_status(), EchStatus::Accepted);
    assert_eq!(s.server_name(), Some(HOST));
    exchange(&mut c, &mut s);
    // Refused from the HelloRetryRequest onwards.
    let (c, _, rc, _, _) = handshake(cc.with_ech(&other).unwrap(), &sc);
    assert!(matches!(rc, Err(e) if e.alert() == Some(AlertDescription::EchRequired)));
    assert_eq!(c.ech_status(), EchStatus::Rejected);
    assert!(c.ech_retry_configs().is_some());
}

#[test]
fn ech_grease_and_server_without_keys() {
    let ca = Ca::new("ECH CA");
    let (cc, sc) = base(&ca);
    let key = EchKey::generate(5, PUBLIC).unwrap();
    let list = key.config_list().unwrap();
    let with_keys = Arc::new(sc.clone().with_ech_keys(vec![key]));
    let without = Arc::new(sc);
    for server in [&with_keys, &without] {
        let (mut c, mut s, rc, rs, first) = handshake(cc.clone().with_ech_grease(), server);
        rc.unwrap();
        rs.unwrap();
        assert_eq!(c.ech_status(), EchStatus::Grease);
        assert!(contains(&first, HOST.as_bytes()));
        exchange(&mut c, &mut s);
    }
    // Server without an ECH key: handshake on the outer hello, refused.
    let (c, s, rc, _, _) = handshake(cc.with_ech(&list).unwrap(), &without);
    assert!(matches!(rc, Err(e) if e.alert() == Some(AlertDescription::EchRequired)));
    assert_eq!(c.ech_status(), EchStatus::Rejected);
    assert!(c.ech_retry_configs().is_none());
    assert_eq!(s.server_name(), Some(PUBLIC));
}

#[test]
fn ech_resumption() {
    let ca = Ca::new("ECH CA");
    let (cc, sc) = base(&ca);
    let key = EchKey::generate(6, PUBLIC).unwrap();
    let list = key.config_list().unwrap();
    let sc = Arc::new(
        sc.with_ech_keys(vec![key])
            .with_session_tickets(Arc::new(AeadTicketer::new(600).unwrap()), 1)
            .unwrap(),
    );
    let cc = Arc::new(cc.with_ech(&list).unwrap());
    let mut c = ClientConnection::new(Arc::clone(&cc), HOST).unwrap();
    let mut s = ServerConnection::new(Arc::clone(&sc));
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    exchange(&mut c, &mut s);
    let session = c.take_sessions().pop().unwrap();
    assert_eq!(session.server_name(), HOST);
    let mut c = ClientConnection::with_session(cc, HOST, Some(session)).unwrap();
    let mut s = ServerConnection::new(sc);
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert!(c.is_resumed());
    assert_eq!(c.ech_status(), EchStatus::Accepted);
    assert_eq!(s.server_name(), Some(HOST));
}

#[test]
fn ech_config_list_parsing() {
    let key = EchKey::generate(9, PUBLIC).unwrap();
    let list = key.config_list().unwrap();
    let parsed = tls_proto::ech::EchConfigList::decode(&list).unwrap();
    assert_eq!(parsed.configs.len(), 1);
    assert_eq!(parsed.configs[0].public_name, PUBLIC);
    assert_eq!(parsed.encode().unwrap(), list);
    // Truncation, empty list, unknown version ignored.
    assert!(tls_proto::ech::EchConfigList::decode(&list[..list.len() - 1]).is_err());
    assert!(
        ClientConfig::new(Arc::new(WebPkiVerifier::new(Ca::new("x").store())))
            .with_ech(&[0, 0])
            .is_err()
    );
    let mut v = list.clone();
    v[2] = 0xfe;
    v[3] = 0x0a;
    assert!(
        tls_proto::ech::EchConfigList::decode(&v)
            .unwrap()
            .configs
            .is_empty()
    );
}

/// P-256 / HKDF-SHA256 / ChaCha20-Poly1305 key with maximum name
/// length, read back from its PEM: accepted; the server sees the
/// `ClientHelloOuter`'s public name and the real name.
#[test]
fn ech_generated_with_suite_and_pem_round_trip() {
    use crypto_core::hpke::{Aead, Kdf, Kem};
    let ca = Ca::new("ECH CA");
    let (cc, sc) = base(&ca);
    let key = EchKey::generate_with(
        9,
        PUBLIC,
        Kem::P256Sha256,
        (Kdf::HkdfSha256, Aead::ChaCha20Poly1305),
        32,
    )
    .unwrap();
    assert_eq!(key.config.maximum_name_length, 32);
    assert_eq!(
        key.config.published_suites_and_extensions(),
        (vec![(0x0001, 0x0003)], 0)
    );
    let pem = key.to_pem().unwrap();
    let text = core::str::from_utf8(pem.expose_secret()).unwrap();
    assert!(text.starts_with("-----BEGIN PRIVATE KEY-----\n"));
    assert!(text.contains("-----BEGIN ECHCONFIG-----\n"));
    let back = EchKey::from_pem(pem.expose_secret()).unwrap();
    assert_eq!(back.config.raw, key.config.raw);
    assert_eq!(
        back.private_bytes().expose_secret(),
        key.private_bytes().expose_secret()
    );
    let list = back.config_list().unwrap();
    let sc = Arc::new(sc.with_ech_keys(vec![back]));
    let (c, s, rc, rs, _) = handshake(cc.with_ech(&list).unwrap(), &sc);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.ech_status(), EchStatus::Accepted);
    assert_eq!(s.server_name(), Some(HOST));
    assert_eq!(s.ech_outer_server_name(), Some(PUBLIC));
}

/// TLS 1.2 ServerHello echoing the session identifier of `first` (the
/// client's first record), with EMS and `renegotiation_info`.
fn forged_tls12_server_hello(first: &[u8]) -> Vec<u8> {
    let sid_len = first[5 + 4 + 2 + 32] as usize;
    let sid = &first[5 + 4 + 2 + 32 + 1..5 + 4 + 2 + 32 + 1 + sid_len];
    let mut body = vec![3, 3];
    body.extend_from_slice(&[0x42; 32]);
    body.push(sid_len as u8);
    body.extend_from_slice(sid);
    body.extend_from_slice(&[0xc0, 0x2b, 0]);
    let exts = [0x00, 0x17, 0, 0, 0xff, 0x01, 0, 1, 0];
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    let mut msg = vec![2, 0];
    msg.extend_from_slice(&(body.len() as u16).to_be_bytes());
    msg.extend_from_slice(&body);
    let mut rec = vec![22, 3, 3];
    rec.extend_from_slice(&(msg.len() as u16).to_be_bytes());
    rec.extend_from_slice(&msg);
    rec
}

/// ECH with TLS 1.2 also enabled: the outer (and inner) hello offer
/// TLS 1.3 only, so a TLS 1.2 `ServerHello` is refused (`protocol_version`);
/// the status stays `Offered` until the confirmation is verified.
#[test]
fn ech_with_tls12_enabled_refuses_tls12_server_hello() {
    use tls_proto::suites::ProtocolVersion;
    let ca = Ca::new("ECH CA");
    let (cc, sc) = base(&ca);
    let key = EchKey::generate(11, PUBLIC).unwrap();
    let list = key.config_list().unwrap();
    let cc = cc
        .with_protocol_versions(&[ProtocolVersion::Tls13, ProtocolVersion::Tls12])
        .unwrap()
        .with_ech(&list)
        .unwrap();
    let mut c = ClientConnection::new(Arc::new(cc.clone()), HOST).unwrap();
    assert_eq!(c.ech_status(), EchStatus::Offered);
    let first = c.take_tls();
    // No TLS 1.2 suite offered (the cipher suite list only: the rest of
    // the hello holds random bytes that may contain any pattern).
    let suites = offered_suites(&first);
    assert!(!suites.is_empty());
    assert!(!suites.contains(&0xc02b), "{suites:04x?}");
    c.read_tls(&forged_tls12_server_hello(&first));
    let e = c.process().unwrap_err();
    assert_eq!(e.alert(), Some(AlertDescription::ProtocolVersion), "{e:?}");
    assert_ne!(c.ech_status(), EchStatus::Accepted);
    // Normal handshake with the same configuration: accepted after the
    // confirmation.
    let sc = Arc::new(sc.with_ech_keys(vec![key]));
    let (mut c, mut s, rc, rs, _) = handshake(cc, &sc);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.ech_status(), EchStatus::Accepted);
    exchange(&mut c, &mut s);
}
