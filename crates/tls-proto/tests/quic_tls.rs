//! TLS 1.3 handshake in QUIC mode (RFC 9001 §4, §8), in memory:
//! messages per level, secrets handed to QUIC and matching on both sides,
//! transport parameters, `HelloRetryRequest`, ticket resumption, 0-RTT
//! (separate secret, QUIC stack context), ECH, server parameters
//! chosen on receipt of the client's, and
//! refusals (ALPN, `quic_transport_parameters` extension, wrong level).

#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

mod common;

use common::{Ca, Kind};
use std::sync::{Arc, OnceLock};
use tls_proto::Error;
use tls_proto::alert::AlertDescription;
use tls_proto::client::ClientConnection;
use tls_proto::config::{ClientConfig, ServerConfig};
use tls_proto::ech::{EchKey, EchStatus};
use tls_proto::kx::NamedGroup;
use tls_proto::quic::tls::{KeyChange, Level, TransportParametersResponder, crypto_error_code};
use tls_proto::server::ServerConnection;
use tls_proto::sign::SingleCert;
use tls_proto::suites::ProtocolVersion;
use tls_proto::ticket::AeadTicketer;
use tls_proto::verify::WebPkiVerifier;

const HOST: &str = "serveur.example";
const CTP: &[u8] = b"\x01\x04\x80\x00\x75\x30"; // max_idle_timeout = 30000
const STP: &[u8] = b"\x03\x02\x45\xc0"; // max_udp_payload_size = 1472

fn ca() -> &'static Ca {
    static CA: OnceLock<Ca> = OnceLock::new();
    CA.get_or_init(|| Ca::new("QUIC CA"))
}

fn client_config() -> ClientConfig {
    ClientConfig::new(Arc::new(WebPkiVerifier::new(ca().store())))
        .with_alpn(&[b"h3"])
        .unwrap()
}

fn server_config() -> ServerConfig {
    let cert = ca().certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    ServerConfig::new(Arc::new(SingleCert(cert)))
        .with_alpn(&[b"h3"])
        .unwrap()
}

/// One side of an in-memory QUIC connection: secrets received.
#[derive(Default)]
struct Keys(Vec<KeyChange>);

/// Shuttles handshake messages per level until stable;
/// returns the first error on each side.
fn pump(
    c: &mut ClientConnection,
    s: &mut ServerConnection,
    ck: &mut Keys,
    sk: &mut Keys,
) -> (Result<(), Error>, Result<(), Error>) {
    let (mut rc, mut rs) = (Ok(()), Ok(()));
    for _ in 0..32 {
        let mut moved = false;
        while let Some((l, d)) = c.quic_write_handshake() {
            moved = true;
            if rs.is_ok() {
                rs = s.quic_read_handshake(l, &d).and_then(|()| s.process());
            }
        }
        while let Some(k) = s.quic_next_key() {
            sk.0.push(k);
        }
        while let Some((l, d)) = s.quic_write_handshake() {
            moved = true;
            if rc.is_ok() {
                rc = c.quic_read_handshake(l, &d).and_then(|()| c.process());
            }
        }
        while let Some(k) = c.quic_next_key() {
            ck.0.push(k);
        }
        if !moved {
            break;
        }
    }
    (rc, rs)
}

fn find(k: &Keys, level: Level, write: bool) -> &KeyChange {
    k.0.iter()
        .find(|x| x.level == level && x.write == write)
        .unwrap()
}

/// The secret emitted by `from` is the one `to` receives (the QUIC stack
/// derives its packet keys from it, RFC 9001 §5).
fn keys_match(from: &KeyChange, to: &KeyChange) {
    assert_eq!(from.secret.expose_secret(), to.secret.expose_secret());
    assert_eq!(from.suite, to.suite);
    assert!(from.write && !to.write);
}

fn connect(
    cc: ClientConfig,
    sc: ServerConfig,
) -> (
    ClientConnection,
    ServerConnection,
    Keys,
    Keys,
    Result<(), Error>,
    Result<(), Error>,
) {
    let mut c = ClientConnection::new_quic(Arc::new(cc), HOST, CTP.to_vec(), None).unwrap();
    let mut s = ServerConnection::new_quic(Arc::new(sc), STP.to_vec()).unwrap();
    let (mut ck, mut sk) = (Keys::default(), Keys::default());
    let (rc, rs) = pump(&mut c, &mut s, &mut ck, &mut sk);
    (c, s, ck, sk, rc, rs)
}

#[test]
fn full_handshake() {
    let (mut c, s, ck, sk, rc, rs) = connect(client_config(), server_config());
    rc.unwrap();
    rs.unwrap();
    assert!(c.is_quic() && s.is_quic());
    assert!(!c.is_handshaking() && !s.is_handshaking());
    assert_eq!(c.protocol_version(), Some(ProtocolVersion::Tls13));
    assert_eq!(c.alpn_protocol(), Some(&b"h3"[..]));
    assert_eq!(c.quic_peer_transport_parameters(), Some(STP));
    assert_eq!(s.quic_peer_transport_parameters(), Some(CTP));
    // No TLS record.
    assert!(!c.wants_write() && c.take_tls().is_empty());
    // Secrets: Handshake then 1-RTT in each direction, matching.
    for l in [Level::Handshake, Level::OneRtt] {
        keys_match(find(&ck, l, true), find(&sk, l, false));
        keys_match(find(&sk, l, true), find(&ck, l, false));
    }
    assert_eq!(ck.0.len(), 4);
    assert_eq!(sk.0.len(), 4);
    // No TLS application data, no KeyUpdate, no close_notify.
    assert!(matches!(c.send(b"x"), Err(Error::InvalidConfig(_))));
    assert!(matches!(c.key_update(false), Err(Error::InvalidConfig(_))));
    assert!(matches!(c.close(), Err(Error::InvalidConfig(_))));
}

#[test]
fn hello_retry_stays_initial() {
    let cc = client_config()
        .with_groups(
            &[NamedGroup::X25519, NamedGroup::Secp256r1],
            &[NamedGroup::X25519],
        )
        .unwrap();
    let sc = server_config()
        .with_groups(&[NamedGroup::Secp256r1])
        .unwrap();
    let (c, _, ck, sk, rc, rs) = connect(cc, sc);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.key_exchange_group(), Some(NamedGroup::Secp256r1));
    keys_match(
        find(&ck, Level::OneRtt, true),
        find(&sk, Level::OneRtt, false),
    );
}

/// Experimental HQC group (decisions.md §1.36) over the QUIC interface,
/// with `HelloRetryRequest`: the large shares travel as CRYPTO data.
#[test]
fn experimental_hqc_group_with_hello_retry() {
    let g = NamedGroup::HqcKem256MlKem1024X448;
    let cc = client_config()
        .with_groups(&[NamedGroup::X25519, g], &[NamedGroup::X25519])
        .unwrap();
    let sc = server_config().with_groups(&[g]).unwrap();
    let (c, s, ck, sk, rc, rs) = connect(cc, sc);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.key_exchange_group(), Some(g));
    assert_eq!(s.key_exchange_group(), Some(g));
    keys_match(
        find(&ck, Level::OneRtt, true),
        find(&sk, Level::OneRtt, false),
    );
}

#[test]
fn resumption_with_ticket() {
    let ticketer = Arc::new(AeadTicketer::new(3600).unwrap());
    let sc = || {
        server_config()
            .with_session_tickets(ticketer.clone(), 1)
            .unwrap()
    };
    let (mut c, _, _, _, rc, rs) = connect(client_config(), sc());
    rc.unwrap();
    rs.unwrap();
    let session = c.take_sessions().pop().unwrap();
    let mut c =
        ClientConnection::new_quic(Arc::new(client_config()), HOST, CTP.to_vec(), Some(session))
            .unwrap();
    let mut s = ServerConnection::new_quic(Arc::new(sc()), STP.to_vec()).unwrap();
    let (mut ck, mut sk) = (Keys::default(), Keys::default());
    let (rc, rs) = pump(&mut c, &mut s, &mut ck, &mut sk);
    rc.unwrap();
    rs.unwrap();
    assert!(c.is_resumed() && s.is_resumed());
    keys_match(
        find(&ck, Level::OneRtt, true),
        find(&sk, Level::OneRtt, false),
    );
}

#[test]
fn zero_rtt_interface() {
    use tls_proto::EarlyDataStatus;
    use tls_proto::ticket::StrikeRegister;
    // 0-RTT at the interface level (RFC 9001 §4.6): ticket with
    // 0xffffffff, 0-RTT secret handed over separately on both sides, QUIC
    // stack context required to be identical.
    let ticketer = Arc::new(AeadTicketer::new(3600).unwrap());
    let registry = Arc::new(StrikeRegister::new(16));
    let sc = || {
        Arc::new(
            server_config()
                .with_session_tickets(ticketer.clone(), 2)
                .unwrap()
                .with_early_data(1, registry.clone())
                .unwrap(),
        )
    };
    let cc = Arc::new(client_config().with_early_data());
    let mut c = ClientConnection::new_quic(Arc::clone(&cc), HOST, CTP.to_vec(), None).unwrap();
    let mut s = ServerConnection::new_quic(sc(), STP.to_vec()).unwrap();
    s.quic_set_zero_rtt_context(b"limites-v1".to_vec());
    let (mut ck, mut sk) = (Keys::default(), Keys::default());
    let (rc, rs) = pump(&mut c, &mut s, &mut ck, &mut sk);
    rc.unwrap();
    rs.unwrap();
    let mut sessions = c.take_sessions();
    assert_eq!(sessions.len(), 2);
    assert_eq!(sessions[0].max_early_data(), u32::MAX);
    assert_eq!(sessions[0].quic_transport_parameters(), Some(STP));
    for (context, accepted) in [(&b"limites-v1"[..], true), (&b"limites-v2"[..], false)] {
        let session = sessions.pop().unwrap();
        let mut c =
            ClientConnection::new_quic(Arc::clone(&cc), HOST, CTP.to_vec(), Some(session)).unwrap();
        let client_key = c.quic_zero_rtt_key();
        assert!(client_key.is_some());
        let mut s = ServerConnection::new_quic(sc(), STP.to_vec()).unwrap();
        s.quic_set_zero_rtt_context(context.to_vec());
        let (mut ck, mut sk) = (Keys::default(), Keys::default());
        let (rc, rs) = pump(&mut c, &mut s, &mut ck, &mut sk);
        rc.unwrap();
        rs.unwrap();
        assert!(c.is_resumed());
        let server_key = s.quic_zero_rtt_key();
        if accepted {
            assert_eq!(c.early_data_status(), EarlyDataStatus::Accepted);
            let (cs, csec) = client_key.unwrap();
            let (ss, ssec) = server_key.unwrap();
            assert_eq!(cs, ss);
            assert_eq!(csec.expose_secret(), ssec.expose_secret());
        } else {
            assert_eq!(c.early_data_status(), EarlyDataStatus::Rejected);
            assert!(server_key.is_none());
        }
    }
}

#[test]
fn ech_in_quic_mode() {
    // The certificate also covers the public name (authenticated refusal).
    const PUBLIC: &str = "public.example";
    let cert = ca().certified(
        Kind::P256,
        &format!("DNS:{HOST},DNS:{PUBLIC}"),
        "serverAuth",
    );
    let sc = ServerConfig::new(Arc::new(SingleCert(cert)))
        .with_alpn(&[b"h3"])
        .unwrap();
    let key = EchKey::generate(11, PUBLIC).unwrap();
    let list = key.config_list().unwrap();
    let sc = sc.with_ech_keys(vec![key]);
    // Accepted: the real name does not appear in the Initial ClientHello.
    let cc = client_config().with_ech(&list).unwrap();
    let mut c = ClientConnection::new_quic(Arc::new(cc), HOST, CTP.to_vec(), None).unwrap();
    let (level, first) = c.quic_write_handshake().unwrap();
    assert_eq!(level, Level::Initial);
    assert!(first.windows(PUBLIC.len()).any(|w| w == PUBLIC.as_bytes()));
    assert!(!first.windows(HOST.len()).any(|w| w == HOST.as_bytes()));
    let mut s = ServerConnection::new_quic(Arc::new(sc.clone()), STP.to_vec()).unwrap();
    s.quic_read_handshake(level, &first).unwrap();
    s.process().unwrap();
    let (mut ck, mut sk) = (Keys::default(), Keys::default());
    let (rc, rs) = pump(&mut c, &mut s, &mut ck, &mut sk);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.ech_status(), EchStatus::Accepted);
    assert_eq!(s.server_name(), Some(HOST));
    // The transport parameters are those of the inner ClientHello.
    assert_eq!(s.quic_peer_transport_parameters(), Some(CTP));
    assert_eq!(c.quic_peer_transport_parameters(), Some(STP));
    keys_match(
        find(&ck, Level::OneRtt, true),
        find(&sk, Level::OneRtt, false),
    );
    // Stale configuration: refused, ech_required handed to QUIC.
    let stale = EchKey::generate(12, PUBLIC).unwrap().config_list().unwrap();
    let cc = client_config().with_ech(&stale).unwrap();
    let (c, s, _, _, rc, _) = connect(cc, sc);
    assert!(matches!(&rc, Err(e) if e.alert() == Some(AlertDescription::EchRequired)));
    assert_eq!(c.ech_status(), EchStatus::Rejected);
    assert_eq!(s.server_name(), Some(PUBLIC));
    assert!(c.ech_retry_configs().is_some());
    assert_eq!(c.quic_alert(), Some(AlertDescription::EchRequired));
}

/// Answers the client's parameters with its own followed by `STP`; refuses
/// those starting with 0xff.
struct Echo(std::sync::Mutex<Vec<Vec<u8>>>);

impl TransportParametersResponder for Echo {
    fn respond(&self, client: &[u8]) -> Result<Vec<u8>, Error> {
        self.0.lock().unwrap().push(client.to_vec());
        if client.first() == Some(&0xff) {
            return Err(Error::protocol(
                AlertDescription::IllegalParameter,
                "parameters refused",
            ));
        }
        Ok([STP, client].concat())
    }
}

#[test]
fn server_parameters_chosen_on_receipt() {
    let seen = Arc::new(Echo(std::sync::Mutex::new(Vec::new())));
    struct Shared(Arc<Echo>);
    impl TransportParametersResponder for Shared {
        fn respond(&self, client: &[u8]) -> Result<Vec<u8>, Error> {
            self.0.respond(client)
        }
    }
    let run = |ctp: &[u8]| {
        let mut c = ClientConnection::new_quic(Arc::new(client_config()), HOST, ctp.to_vec(), None)
            .unwrap();
        let mut s = ServerConnection::new_quic_responder(
            Arc::new(server_config()),
            Box::new(Shared(Arc::clone(&seen))),
        )
        .unwrap();
        let (mut ck, mut sk) = (Keys::default(), Keys::default());
        let (rc, rs) = pump(&mut c, &mut s, &mut ck, &mut sk);
        (c, rc, rs)
    };
    let (c, rc, rs) = run(CTP);
    rc.unwrap();
    rs.unwrap();
    let expected = [STP, CTP].concat();
    assert_eq!(c.quic_peer_transport_parameters(), Some(&expected[..]));
    assert_eq!(seen.0.lock().unwrap().as_slice(), &[CTP.to_vec()]);
    // Refusal by the QUIC stack: alert carried by the error.
    let (c, rc, rs) = run(b"\xff\x00");
    assert!(matches!(&rs, Err(e) if e.alert() == Some(AlertDescription::IllegalParameter)));
    // No TLS alert in QUIC: the client waits (CONNECTION_CLOSE).
    assert!(rc.is_ok() && c.is_handshaking());
    assert!(c.quic_peer_transport_parameters().is_none());
}

#[test]
fn alpn_is_mandatory() {
    // Configurations without ALPN refused at creation.
    let bare = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca().store())));
    assert!(ClientConnection::new_quic(Arc::new(bare), HOST, vec![], None).is_err());
    let both = client_config()
        .with_protocol_versions(&[ProtocolVersion::Tls13, ProtocolVersion::Tls12])
        .unwrap();
    assert!(ClientConnection::new_quic(Arc::new(both), HOST, vec![], None).is_err());
    // No common protocol: no_application_protocol, CRYPTO_ERROR code.
    let sc = server_config().with_alpn(&[b"other"]).unwrap();
    let (c, s, _, _, rc, rs) = connect(client_config(), sc);
    // The alert is not sent by TLS: QUIC carries it in
    // CONNECTION_CLOSE; the client stays in the handshake.
    rc.unwrap();
    assert!(c.is_handshaking());
    let a = rs.unwrap_err().alert();
    assert_eq!(a, Some(AlertDescription::NoApplicationProtocol));
    assert_eq!(s.quic_alert(), a);
    assert_eq!(crypto_error_code(a.unwrap()), 0x0178);
    assert!(c.quic_alert().is_none());
}

#[test]
fn transport_parameters_extension_rules() {
    // TLS ClientHello (without 0x39) presented to a QUIC server:
    // missing_extension.
    let mut tls = ClientConnection::new(Arc::new(client_config()), HOST).unwrap();
    let rec = tls.take_tls();
    let mut s = ServerConnection::new_quic(Arc::new(server_config()), STP.to_vec()).unwrap();
    s.quic_read_handshake(Level::Initial, &rec[5..]).unwrap();
    assert_eq!(
        s.process().unwrap_err().alert(),
        Some(AlertDescription::MissingExtension)
    );
    // QUIC ClientHello in a record presented to a TLS server:
    // unsupported_extension.
    let mut q =
        ClientConnection::new_quic(Arc::new(client_config()), HOST, CTP.to_vec(), None).unwrap();
    let (l, ch) = q.quic_write_handshake().unwrap();
    assert_eq!(l, Level::Initial);
    let mut rec = vec![22, 3, 1];
    rec.extend_from_slice(&u16::try_from(ch.len()).unwrap().to_be_bytes());
    rec.extend_from_slice(&ch);
    let mut s = ServerConnection::new(Arc::new(server_config()));
    s.read_tls(&rec);
    assert_eq!(
        s.process().unwrap_err().alert(),
        Some(AlertDescription::UnsupportedExtension)
    );
}

#[test]
fn wrong_level_is_refused() {
    let mut q =
        ClientConnection::new_quic(Arc::new(client_config()), HOST, CTP.to_vec(), None).unwrap();
    let (_, ch) = q.quic_write_handshake().unwrap();
    let mut s = ServerConnection::new_quic(Arc::new(server_config()), STP.to_vec()).unwrap();
    assert_eq!(
        s.quic_read_handshake(Level::Handshake, &ch)
            .unwrap_err()
            .alert(),
        Some(AlertDescription::UnexpectedMessage)
    );
    assert_eq!(s.quic_alert(), Some(AlertDescription::UnexpectedMessage));
    // Outside QUIC mode: local refusal.
    let mut t = ServerConnection::new(Arc::new(server_config()));
    assert!(matches!(
        t.quic_read_handshake(Level::Initial, &ch),
        Err(Error::InvalidConfig(_))
    ));
}
