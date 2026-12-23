//! Hardened TLS 1.2 profile in memory (decisions.md §1.18): each suite
//! and key family, version choice, downgrade sentinels,
//! `TLS_FALLBACK_SCSV`, *Extended Master Secret* required on both
//! sides, `Finished` without `change_cipher_spec`, client authentication
//! (ECDSA and Ed25519, which signs the plaintext transcript), ticket
//! resumption and deferred steps.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    missing_docs
)]

mod common;

use common::{Ca, Kind, pump};
use std::sync::{Arc, OnceLock};
use tls_proto::Error;
use tls_proto::alert::AlertDescription;
use tls_proto::client::ClientConnection;
use tls_proto::codec::Reader;
use tls_proto::config::{ClientConfig, ServerConfig};
use tls_proto::handshake::ext::{Extensions, typ};
use tls_proto::handshake::msgs::{ClientHello, ServerHello};
use tls_proto::handshake::split_message;
use tls_proto::record::{ContentType, split_record, write_plaintext};
use tls_proto::server::ServerConnection;
use tls_proto::sign::{CertifiedKey, SigningKey, SingleCert};
use tls_proto::sigs::SignatureScheme;
use tls_proto::step::{Completion, PendingOperation, Step};
use tls_proto::suites::{CipherSuite, ProtocolVersion, Tls12Auth};
use tls_proto::ticket::AeadTicketer;
use tls_proto::verify::{ClientCertVerifier, ServerCertVerifier, WebPkiVerifier};

const HOST: &str = "serveur.example";
const BOTH: [ProtocolVersion; 2] = [ProtocolVersion::Tls13, ProtocolVersion::Tls12];
const ONLY12: [ProtocolVersion; 1] = [ProtocolVersion::Tls12];

/// CA shared by the file (the RSA key is slow to generate in debug).
fn ca() -> &'static Ca {
    static CA: OnceLock<Ca> = OnceLock::new();
    CA.get_or_init(|| Ca::new("TLS 1.2 CA"))
}

/// Server RSA certificate, generated once.
fn rsa_cert() -> Arc<CertifiedKey> {
    static CERT: OnceLock<Arc<CertifiedKey>> = OnceLock::new();
    Arc::clone(
        CERT.get_or_init(|| ca().certified(Kind::Rsa2048, &format!("DNS:{HOST}"), "serverAuth")),
    )
}

fn server_cert(kind: Kind) -> Arc<CertifiedKey> {
    match kind {
        Kind::Rsa2048 => rsa_cert(),
        k => ca().certified(k, &format!("DNS:{HOST}"), "serverAuth"),
    }
}

fn client_config(versions: &[ProtocolVersion]) -> ClientConfig {
    ClientConfig::new(Arc::new(WebPkiVerifier::new(ca().store())))
        .with_protocol_versions(versions)
        .unwrap()
}

fn server_config(kind: Kind, versions: &[ProtocolVersion]) -> ServerConfig {
    ServerConfig::new(Arc::new(SingleCert(server_cert(kind))))
        .with_protocol_versions(versions)
        .unwrap()
}

fn connect(
    cc: ClientConfig,
    sc: ServerConfig,
) -> (
    ClientConnection,
    ServerConnection,
    Result<(), Error>,
    Result<(), Error>,
) {
    let mut c = ClientConnection::new(Arc::new(cc), HOST).unwrap();
    let mut s = ServerConnection::new(Arc::new(sc));
    let (rc, rs) = pump(&mut c, &mut s);
    (c, s, rc, rs)
}

/// Exchanges `len` bytes in each direction.
fn exchange(c: &mut ClientConnection, s: &mut ServerConnection, len: usize) {
    let data: Vec<u8> = (0..len).map(|i| (i % 249) as u8).collect();
    c.send(&data).unwrap();
    s.send(&data).unwrap();
    let mut a = Vec::new();
    let mut b = Vec::new();
    let mut buf = vec![0u8; 8192];
    for _ in 0..64 {
        let (rc, rs) = pump(c, s);
        rc.unwrap();
        rs.unwrap();
        loop {
            let n = s.recv(&mut buf);
            if n == 0 {
                break;
            }
            a.extend_from_slice(&buf[..n]);
        }
        loop {
            let n = c.recv(&mut buf);
            if n == 0 {
                break;
            }
            b.extend_from_slice(&buf[..n]);
        }
        if a.len() == len && b.len() == len {
            break;
        }
    }
    assert_eq!(a, data);
    assert_eq!(b, data);
}

/// Common checks of an established TLS 1.2 connection.
fn check_established(c: &mut ClientConnection, s: &mut ServerConnection, suite: CipherSuite) {
    assert!(!c.is_handshaking() && !s.is_handshaking());
    assert_eq!(c.protocol_version(), Some(ProtocolVersion::Tls12));
    assert_eq!(s.protocol_version(), Some(ProtocolVersion::Tls12));
    assert_eq!(c.cipher_suite(), Some(suite));
    assert_eq!(s.cipher_suite(), Some(suite));
    exchange(c, s, 40_000);
    // RFC 5705 exporter: identical on both sides, absent and empty
    // contexts distinct, reserved label refused.
    let (mut a, mut b, mut d) = ([0u8; 32], [0u8; 32], [0u8; 32]);
    c.export_keying_material(b"EXPERIMENTAL x", Some(b""), &mut a)
        .unwrap();
    s.export_keying_material(b"EXPERIMENTAL x", Some(b""), &mut b)
        .unwrap();
    s.export_keying_material(b"EXPERIMENTAL x", None, &mut d)
        .unwrap();
    assert_eq!(a, b);
    assert_ne!(a, d);
    assert!(
        c.export_keying_material(b"key expansion", None, &mut a)
            .is_err()
    );
    // No KeyUpdate in TLS 1.2.
    assert!(matches!(c.key_update(false), Err(Error::InvalidConfig(_))));
}

#[test]
fn every_suite_and_key_family() {
    for suite in CipherSuite::TLS12 {
        let kinds: &[Kind] = match suite.tls12_auth().unwrap() {
            Tls12Auth::Ecdsa => &[Kind::P256, Kind::P384, Kind::Ed25519],
            Tls12Auth::Rsa => &[Kind::Rsa2048],
        };
        for kind in kinds {
            let cc = client_config(&ONLY12)
                .with_cipher_suites(&[suite])
                .unwrap()
                .with_alpn(&[b"h2", b"http/1.1"])
                .unwrap();
            let sc = server_config(*kind, &BOTH)
                .with_alpn(&[b"http/1.1"])
                .unwrap();
            let (mut c, mut s, rc, rs) = connect(cc, sc);
            rc.unwrap();
            rs.unwrap();
            check_established(&mut c, &mut s, suite);
            assert_eq!(c.alpn_protocol(), Some(&b"http/1.1"[..]), "{kind:?}");
            assert_eq!(s.server_name(), Some(HOST));
            assert_eq!(c.peer_certificates().len(), 1);
            assert!(c.key_exchange_group().is_some_and(|g| !g.is_hybrid()));
            c.close().unwrap();
            let (rc, rs) = pump(&mut c, &mut s);
            rc.unwrap();
            rs.unwrap();
            assert!(s.peer_has_closed());
        }
    }
}

#[test]
fn version_selection() {
    // Both enabled on both sides: TLS 1.3.
    let (c, _, rc, rs) = connect(client_config(&BOTH), server_config(Kind::P256, &BOTH));
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.protocol_version(), Some(ProtocolVersion::Tls13));
    // Client 1.3 + 1.2 against a 1.2-only server: TLS 1.2 (no
    // sentinel, the server does not know TLS 1.3).
    let (mut c, mut s, rc, rs) = connect(client_config(&BOTH), server_config(Kind::P256, &ONLY12));
    rc.unwrap();
    rs.unwrap();
    check_established(&mut c, &mut s, CipherSuite::EcdheEcdsaAes128GcmSha256);
    // By default, TLS 1.2 is neither offered nor accepted.
    let default_client = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca().store())));
    let (_, _, rc, rs) = connect(default_client, server_config(Kind::P256, &ONLY12));
    assert_eq!(
        rs.unwrap_err().alert(),
        Some(AlertDescription::ProtocolVersion)
    );
    assert!(rc.is_err());
    let default_server = ServerConfig::new(Arc::new(SingleCert(server_cert(Kind::P256))));
    let (_, _, rc, rs) = connect(client_config(&ONLY12), default_server);
    assert_eq!(
        rs.unwrap_err().alert(),
        Some(AlertDescription::ProtocolVersion)
    );
    assert!(rc.is_err());
}

/// The hardened TLS 1.2 exception (decisions.md §1.18) is traced by the
/// registry `crypto_core::policy::exception` only when TLS 1.2 is actually
/// negotiated: once per side, never for TLS 1.3 nor for a refused 1.2.
#[test]
fn tls12_exception_is_traced_only_when_negotiated() {
    use crypto_core::policy::exception::{Exception, thread_count};
    let e = Exception::Tls12Hardened;
    let before = thread_count(e);
    let (_, _, rc, rs) = connect(client_config(&BOTH), server_config(Kind::P256, &BOTH));
    rc.unwrap();
    rs.unwrap();
    assert_eq!(thread_count(e), before, "TLS 1.3 must not grant it");
    let default_client = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca().store())));
    let (_, _, rc, _) = connect(default_client, server_config(Kind::P256, &ONLY12));
    assert!(rc.is_err());
    assert_eq!(thread_count(e), before, "refused TLS 1.2 must not grant it");
    let (c, _, rc, rs) = connect(client_config(&ONLY12), server_config(Kind::P256, &ONLY12));
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.protocol_version(), Some(ProtocolVersion::Tls12));
    assert_eq!(thread_count(e), before + 2, "one grant per side");
}

/// First (plaintext) record of `bytes`: message body.
fn first_handshake(bytes: &[u8]) -> Vec<u8> {
    let (h, n) = split_record(bytes, 1 << 15).unwrap().unwrap();
    assert_eq!(h.content_type, ContentType::Handshake);
    bytes[5..n].to_vec()
}

/// Re-encodes a `ClientHello` into a record after `edit`.
fn rewrite_client_hello(
    msg: &[u8],
    edit: impl FnOnce(&mut Vec<u16>, &mut Vec<(u16, Vec<u8>)>),
) -> Vec<u8> {
    let (_, body) = split_message(msg).unwrap();
    let mut ch = ClientHello::decode(body).unwrap();
    let mut list: Vec<(u16, Vec<u8>)> = ch
        .extensions
        .types()
        .map(|t| (t, ch.extensions.get(t).unwrap().to_vec()))
        .collect();
    edit(&mut ch.cipher_suites, &mut list);
    let mut e = Extensions::new();
    for (t, d) in &list {
        e.push_with(*t, |w| {
            w.bytes(d);
            Ok(())
        })
        .unwrap();
    }
    ch.extensions = e;
    let mut m = Vec::new();
    ch.encode(&mut m).unwrap();
    let mut rec = Vec::new();
    write_plaintext(ContentType::Handshake, 0x0301, &m, &mut rec).unwrap();
    rec
}

#[test]
fn downgrade_sentinel_and_fallback_scsv() {
    // A 1.3 + 1.2 server negotiating 1.2 with a 1.2-only client: the
    // DOWNGRD\x01 sentinel is set; a client that also offers 1.3
    // refuses it.
    let sc = Arc::new(server_config(Kind::P256, &BOTH));
    let mut c12 = ClientConnection::new(Arc::new(client_config(&ONLY12)), HOST).unwrap();
    let mut s = ServerConnection::new(Arc::clone(&sc));
    s.read_tls(&c12.take_tls());
    s.process().unwrap();
    let flight = s.take_tls();
    let sh = first_handshake(&flight);
    let (_, body) = split_message(&sh).unwrap();
    assert_eq!(
        &ServerHello::decode(body).unwrap().random[24..],
        b"DOWNGRD\x01"
    );
    let mut c13 = ClientConnection::new(Arc::new(client_config(&BOTH)), HOST).unwrap();
    let _ = c13.take_tls();
    c13.read_tls(&flight);
    assert_eq!(
        c13.process().unwrap_err().alert(),
        Some(AlertDescription::IllegalParameter)
    );
    // The 1.2-only client, for its part, accepts the sentinel.
    c12.read_tls(&flight);
    c12.process().unwrap();

    // TLS_FALLBACK_SCSV from a 1.2 client to a server that knows 1.3.
    let mut c = ClientConnection::new(Arc::new(client_config(&ONLY12)), HOST).unwrap();
    let ch = first_handshake(&c.take_tls());
    let rec = rewrite_client_hello(&ch, |suites, _| suites.push(0x5600));
    let mut s = ServerConnection::new(Arc::clone(&sc));
    s.read_tls(&rec);
    assert_eq!(
        s.process().unwrap_err().alert(),
        Some(AlertDescription::InappropriateFallback)
    );
    // Accepted by a 1.2-only server.
    let mut s = ServerConnection::new(Arc::new(server_config(Kind::P256, &ONLY12)));
    s.read_tls(&rec);
    s.process().unwrap();
}

#[test]
fn extended_master_secret_is_mandatory() {
    // ClientHello without EMS: refused.
    let mut c = ClientConnection::new(Arc::new(client_config(&ONLY12)), HOST).unwrap();
    let ch = first_handshake(&c.take_tls());
    let rec = rewrite_client_hello(&ch, |_, ext| {
        ext.retain(|(t, _)| *t != typ::EXTENDED_MASTER_SECRET);
    });
    let mut s = ServerConnection::new(Arc::new(server_config(Kind::P256, &ONLY12)));
    s.read_tls(&rec);
    assert_eq!(
        s.process().unwrap_err().alert(),
        Some(AlertDescription::HandshakeFailure)
    );

    // ServerHello without EMS: refused by the client.
    let mut c = ClientConnection::new(Arc::new(client_config(&ONLY12)), HOST).unwrap();
    let mut s = ServerConnection::new(Arc::new(server_config(Kind::P256, &ONLY12)));
    s.read_tls(&c.take_tls());
    s.process().unwrap();
    let flight = s.take_tls();
    let sh = first_handshake(&flight);
    let (_, body) = split_message(&sh).unwrap();
    let mut hello = ServerHello::decode(body).unwrap();
    let mut e = Extensions::new();
    for t in hello.extensions.types() {
        if t != typ::EXTENDED_MASTER_SECRET {
            let d = hello.extensions.get(t).unwrap().to_vec();
            e.push_with(t, |w| {
                w.bytes(&d);
                Ok(())
            })
            .unwrap();
        }
    }
    hello.extensions = e;
    let mut m = Vec::new();
    hello.encode(&mut m).unwrap();
    let mut rec = Vec::new();
    write_plaintext(ContentType::Handshake, 0x0303, &m, &mut rec).unwrap();
    c.read_tls(&rec);
    assert_eq!(
        c.process().unwrap_err().alert(),
        Some(AlertDescription::HandshakeFailure)
    );
}

/// Splits `bytes` into records.
fn records(bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut off = 0;
    while off < bytes.len() {
        let (_, n) = split_record(&bytes[off..], 1 << 15).unwrap().unwrap();
        out.push(bytes[off..off + n].to_vec());
        off += n;
    }
    out
}

#[test]
fn finished_requires_change_cipher_spec() {
    let mut c = ClientConnection::new(Arc::new(client_config(&ONLY12)), HOST).unwrap();
    let mut s = ServerConnection::new(Arc::new(server_config(Kind::P256, &ONLY12)));
    s.read_tls(&c.take_tls());
    s.process().unwrap();
    c.read_tls(&s.take_tls());
    c.process().unwrap();
    // Client's second flight: ClientKeyExchange, CCS, Finished. Without the
    // CCS, the protected Finished is not accepted.
    let flight: Vec<Vec<u8>> = records(&c.take_tls())
        .into_iter()
        .filter(|r| r[0] != 20)
        .collect();
    assert_eq!(flight.len(), 2);
    for r in &flight {
        s.read_tls(r);
    }
    assert!(s.process().is_err());
}

#[test]
fn client_authentication() {
    for kind in [Kind::P256, Kind::Ed25519] {
        let id = ca().certified(kind, "DNS:client.example", "clientAuth");
        let cc = client_config(&ONLY12).with_client_auth(id);
        let sc = server_config(Kind::P256, &ONLY12)
            .with_client_auth(Arc::new(WebPkiVerifier::new(ca().store())));
        let (mut c, mut s, rc, rs) = connect(cc, sc);
        rc.unwrap();
        rs.unwrap();
        assert_eq!(s.peer_certificates().len(), 1, "{kind:?}");
        check_established(&mut c, &mut s, CipherSuite::EcdheEcdsaAes128GcmSha256);
    }
    // Certificate required but absent: handshake_failure (TLS 1.2).
    let sc = server_config(Kind::P256, &ONLY12)
        .with_client_auth(Arc::new(WebPkiVerifier::new(ca().store())));
    let (_, _, rc, rs) = connect(client_config(&ONLY12), sc);
    assert_eq!(
        rs.unwrap_err().alert(),
        Some(AlertDescription::HandshakeFailure)
    );
    assert!(rc.is_err());
    // Only requested: handshake without a client certificate.
    let sc = server_config(Kind::P256, &ONLY12)
        .with_client_auth(Arc::new(WebPkiVerifier::new(ca().store()).optional()));
    let (_, s, rc, rs) = connect(client_config(&ONLY12), sc);
    rc.unwrap();
    rs.unwrap();
    assert!(s.peer_certificates().is_empty());
}

#[test]
fn ticket_resumption() {
    let ticketer = Arc::new(AeadTicketer::new(600).unwrap());
    let sc = Arc::new(
        server_config(Kind::P256, &BOTH)
            .with_session_tickets(ticketer, 1)
            .unwrap(),
    );
    let cc = Arc::new(client_config(&ONLY12));
    let mut c = ClientConnection::new(Arc::clone(&cc), HOST).unwrap();
    let mut s = ServerConnection::new(Arc::clone(&sc));
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert!(!c.is_resumed());
    let mut sessions = c.take_sessions();
    assert_eq!(sessions.len(), 1);
    let session = sessions.pop().unwrap();
    assert_eq!(session.protocol_version(), ProtocolVersion::Tls12);

    let mut c2 = ClientConnection::with_session(Arc::clone(&cc), HOST, Some(session)).unwrap();
    let mut s2 = ServerConnection::new(Arc::clone(&sc));
    let (rc, rs) = pump(&mut c2, &mut s2);
    rc.unwrap();
    rs.unwrap();
    assert!(c2.is_resumed() && s2.is_resumed());
    assert_eq!(c2.peer_certificates().len(), 1);
    check_established(&mut c2, &mut s2, CipherSuite::EcdheEcdsaAes128GcmSha256);
    // A new ticket is issued on resumption.
    let again = c2.take_sessions().pop().unwrap();

    // Other server (other ticket key): full handshake.
    let other = Arc::new(
        server_config(Kind::P256, &BOTH)
            .with_session_tickets(Arc::new(AeadTicketer::new(600).unwrap()), 1)
            .unwrap(),
    );
    let mut c3 = ClientConnection::with_session(Arc::clone(&cc), HOST, Some(again)).unwrap();
    let mut s3 = ServerConnection::new(other);
    let (rc, rs) = pump(&mut c3, &mut s3);
    rc.unwrap();
    rs.unwrap();
    assert!(!c3.is_resumed() && !s3.is_resumed());

    // A TLS 1.2 session is not offered by a TLS 1.3-only client.
    let s4 = c3.take_sessions().pop().unwrap();
    let c13 = Arc::new(ClientConfig::new(Arc::new(WebPkiVerifier::new(
        ca().store(),
    ))));
    let mut c4 = ClientConnection::with_session(c13, HOST, Some(s4)).unwrap();
    let mut s4 = ServerConnection::new(Arc::clone(&sc));
    let (rc, rs) = pump(&mut c4, &mut s4);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c4.protocol_version(), Some(ProtocolVersion::Tls13));
    assert!(!c4.is_resumed());
}

/// Verifier and key that always defer.
struct Later;

impl ServerCertVerifier for Later {
    fn verify_server_cert(
        &self,
        _: &[u8],
        _: &[&[u8]],
        _: &str,
        _: Option<&[u8]>,
    ) -> Result<Step<()>, Error> {
        Ok(Step::Deferred)
    }
}

impl ClientCertVerifier for Later {
    fn mandatory(&self) -> bool {
        true
    }
    fn verify_client_cert(&self, _: &[u8], _: &[&[u8]]) -> Result<Step<()>, Error> {
        Ok(Step::Deferred)
    }
}

struct LaterKey(Arc<CertifiedKey>);

impl SigningKey for LaterKey {
    fn schemes(&self) -> &[SignatureScheme] {
        self.0.key().schemes()
    }
    fn sign(&self, _: SignatureScheme, _: &[u8]) -> Result<Step<Vec<u8>>, Error> {
        Ok(Step::Deferred)
    }
}

fn later(real: &Arc<CertifiedKey>) -> Arc<CertifiedKey> {
    Arc::new(
        CertifiedKey::new(real.chain().to_vec(), Arc::new(LaterKey(Arc::clone(real)))).unwrap(),
    )
}

fn sign_now(real: &CertifiedKey, scheme: SignatureScheme, message: &[u8]) -> Vec<u8> {
    match real.key().sign(scheme, message).unwrap() {
        Step::Ready(s) => s,
        Step::Deferred => panic!("local key deferred"),
    }
}

#[test]
fn every_step_can_be_deferred() {
    let real_server = server_cert(Kind::P256);
    let real_client = ca().certified(Kind::Ed25519, "DNS:client.example", "clientAuth");
    let cc = ClientConfig::new(Arc::new(Later))
        .with_protocol_versions(&ONLY12)
        .unwrap()
        .with_client_auth(later(&real_client));
    let sc = ServerConfig::new(Arc::new(SingleCert(later(&real_server))))
        .with_protocol_versions(&ONLY12)
        .unwrap()
        .with_client_auth(Arc::new(Later));
    let mut c = ClientConnection::new(Arc::new(cc), HOST).unwrap();
    let mut s = ServerConnection::new(Arc::new(sc));
    let verifier = WebPkiVerifier::new(ca().store());
    let mut seen = Vec::new();
    for _ in 0..16 {
        let (rc, rs) = pump(&mut c, &mut s);
        rc.unwrap();
        rs.unwrap();
        if let Some(op) = s.pending_operation() {
            let comp = match op {
                PendingOperation::Sign { scheme, message } => {
                    seen.push("server signature");
                    Completion::Signed(Ok(sign_now(&real_server, scheme, message)))
                }
                PendingOperation::VerifyClientCertificate {
                    end_entity,
                    intermediates,
                } => {
                    seen.push("client verification");
                    Completion::Verified(
                        verifier
                            .verify_client_cert(end_entity, &intermediates)
                            .map(|_| ()),
                    )
                }
                other => panic!("{other:?}"),
            };
            s.complete_operation(comp).unwrap();
            continue;
        }
        if let Some(op) = c.pending_operation() {
            let comp = match op {
                PendingOperation::VerifyServerCertificate {
                    end_entity,
                    intermediates,
                    server_name,
                    ocsp_response,
                } => {
                    seen.push("server verification");
                    Completion::Verified(
                        verifier
                            .verify_server_cert(
                                end_entity,
                                &intermediates,
                                server_name,
                                ocsp_response,
                            )
                            .map(|_| ()),
                    )
                }
                PendingOperation::Sign { scheme, message } => {
                    seen.push("client signature");
                    Completion::Signed(Ok(sign_now(&real_client, scheme, message)))
                }
                other => panic!("{other:?}"),
            };
            c.complete_operation(comp).unwrap();
            continue;
        }
        if !c.is_handshaking() && !s.is_handshaking() {
            break;
        }
    }
    assert_eq!(
        seen,
        [
            "server signature",
            "server verification",
            "client verification",
            "client signature"
        ]
    );
    check_established(&mut c, &mut s, CipherSuite::EcdheEcdsaAes128GcmSha256);
}

#[test]
fn server_hello_extensions_are_checked() {
    // Response carrying an extension not offered (key_share): refused.
    let mut c = ClientConnection::new(Arc::new(client_config(&ONLY12)), HOST).unwrap();
    let mut s = ServerConnection::new(Arc::new(server_config(Kind::P256, &ONLY12)));
    s.read_tls(&c.take_tls());
    s.process().unwrap();
    let sh = first_handshake(&s.take_tls());
    let (_, body) = split_message(&sh).unwrap();
    let mut hello = ServerHello::decode(body).unwrap();
    hello
        .extensions
        .push_with(typ::KEY_SHARE, |w| {
            w.u16(0x1d);
            Ok(())
        })
        .unwrap();
    let mut m = Vec::new();
    hello.encode(&mut m).unwrap();
    let mut rec = Vec::new();
    write_plaintext(ContentType::Handshake, 0x0303, &m, &mut rec).unwrap();
    c.read_tls(&rec);
    assert_eq!(
        c.process().unwrap_err().alert(),
        Some(AlertDescription::UnsupportedExtension)
    );
    // Reading a header to check the test helper itself.
    assert_eq!(Reader::new(&rec).u8().unwrap(), 22);
}

/// Test secret log (`SSLKEYLOGFILE` lines).
#[derive(Default)]
struct Lines(std::sync::Mutex<Vec<String>>);

impl tls_proto::keylog::KeyLog for Lines {
    fn log(&self, label: &'static str, client_random: &[u8; 32], secret: &[u8]) {
        self.0.lock().unwrap().push(
            String::from_utf8(
                tls_proto::keylog::format_line(label, client_random, secret)
                    .expose_secret()
                    .to_vec(),
            )
            .unwrap(),
        );
    }
}

#[test]
fn key_log_matches_on_both_sides() {
    for (versions, labels) in [
        (
            &BOTH[..],
            &[
                "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
                "CLIENT_TRAFFIC_SECRET_0",
                "EXPORTER_SECRET",
                "SERVER_HANDSHAKE_TRAFFIC_SECRET",
                "SERVER_TRAFFIC_SECRET_0",
            ][..],
        ),
        (&ONLY12[..], &["CLIENT_RANDOM"][..]),
    ] {
        let (lc, ls) = (Arc::new(Lines::default()), Arc::new(Lines::default()));
        let cc = client_config(versions).with_key_log(lc.clone());
        let sc = server_config(Kind::P256, &BOTH).with_key_log(ls.clone());
        let (_, _, rc, rs) = connect(cc, sc);
        rc.unwrap();
        rs.unwrap();
        let mut a = lc.0.lock().unwrap().clone();
        let mut b = ls.0.lock().unwrap().clone();
        a.sort();
        b.sort();
        assert_eq!(a, b);
        let got: Vec<&str> = a.iter().map(|l| l.split(' ').next().unwrap()).collect();
        assert_eq!(got, labels);
        // Same client random on every line.
        assert!(
            a.iter()
                .all(|l| l.split(' ').nth(1) == a[0].split(' ').nth(1))
        );
    }
    // Without a log: nothing is emitted (and nothing fails).
    let (_, _, rc, rs) = connect(client_config(&ONLY12), server_config(Kind::P256, &BOTH));
    rc.unwrap();
    rs.unwrap();
}
