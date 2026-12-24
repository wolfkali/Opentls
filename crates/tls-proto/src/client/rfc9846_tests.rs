//! RFC 9846 (TLS 1.3 revision) conformance: in-memory loopback between the
//! OpenTLS client and server, with messages altered or forged inside the
//! crate (client internals reachable from this child module). One test per
//! difference of `docs/specs/tls-proto.md` §1.1 ter that is observable on the
//! wire.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::expect_used
)]

use super::{ClientConnection, State};
use crate::Error;
use crate::alert::{Alert, AlertDescription};
use crate::codec::LenPrefix;
use crate::config::{ClientConfig, ServerConfig};
use crate::handshake::ext::{self, Extensions, typ};
use crate::handshake::msgs::{ClientHello, HELLO_RETRY_RANDOM, ServerHello};
use crate::hooks::{CONTENT_ALERT, MessageObserver};
use crate::kx::NamedGroup;
use crate::psk::ExternalPsk;
use crate::server::ServerConnection;
use crate::sign::SingleCert;
use crate::suites::ProtocolVersion;
use crate::test_common::{Ca, Kind, pump};
use crate::ticket::AeadTicketer;
use crate::transcript::Transcript;
use crate::verify::WebPkiVerifier;
use crypto_core::digest::DigestAlgorithm;
use std::sync::{Arc, Mutex};

const HOST: &str = "serveur.example";

fn configs(ca: &Ca) -> (ClientConfig, ServerConfig) {
    let cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    (
        ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store()))),
        ServerConfig::new(Arc::new(SingleCert(cert))),
    )
}

fn connected(cc: ClientConfig, sc: ServerConfig) -> (ClientConnection, ServerConnection) {
    let mut c = ClientConnection::new(Arc::new(cc), HOST).unwrap();
    let mut s = ServerConnection::new(Arc::new(sc));
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    (c, s)
}

/// The first `ClientHello` of `c` (one plaintext record), as a message.
fn client_hello_message(wire: &[u8]) -> &[u8] {
    assert_eq!(wire[0], 22);
    let len = usize::from(u16::from_be_bytes([wire[3], wire[4]]));
    &wire[5..5 + len]
}

/// RFC 9846 §4.2.2 and appendix E.5: a server receiving a
/// `ClientHello.legacy_version` other than 0x0303 aborts with
/// `protocol_version`, `supported_versions` notwithstanding.
#[test]
fn server_refuses_legacy_version_other_than_tls12() {
    let ca = Ca::new("Test CA");
    for legacy in [0x0301u16, 0x0302, 0x0304, 0x7f1c] {
        let (cc, sc) = configs(&ca);
        let mut c = ClientConnection::new(Arc::new(cc), HOST).unwrap();
        let mut s = ServerConnection::new(Arc::new(sc));
        let mut wire = c.take_tls();
        wire[9..11].copy_from_slice(&legacy.to_be_bytes());
        s.read_tls(&wire);
        assert_eq!(
            s.process().unwrap_err().alert(),
            Some(AlertDescription::ProtocolVersion),
            "legacy_version {legacy:#06x}"
        );
        assert_eq!(s.take_tls(), [21, 3, 3, 0, 2, 2, 70]);
    }
}

/// Client fed the server's first flight after `alter` changed it.
fn client_error_after(alter: impl FnOnce(&mut Vec<u8>)) -> Error {
    let ca = Ca::new("Test CA");
    let (cc, sc) = configs(&ca);
    let mut c = ClientConnection::new(Arc::new(cc), HOST).unwrap();
    let mut s = ServerConnection::new(Arc::new(sc));
    s.read_tls(&c.take_tls());
    s.process().unwrap();
    let mut flight = s.take_tls();
    alter(&mut flight);
    c.read_tls(&flight);
    c.process().unwrap_err()
}

/// RFC 9846 §4.2.3: a TLS 1.3 `ServerHello` whose `legacy_version` is not
/// 0x0303 gives `protocol_version`; a non-zero compression method gives
/// `illegal_parameter`.
#[test]
fn client_checks_server_hello_legacy_fields() {
    let e = client_error_after(|f| f[9..11].copy_from_slice(&[3, 2]));
    assert_eq!(e.alert(), Some(AlertDescription::ProtocolVersion));
    let e = client_error_after(|f| {
        // header(5) ‖ type+len(4) ‖ version(2) ‖ random(32) ‖ session id
        let sid = usize::from(f[5 + 4 + 34]);
        f[5 + 4 + 34 + 1 + sid + 2] = 1;
    });
    assert_eq!(e.alert(), Some(AlertDescription::IllegalParameter));
}

/// RFC 9846 §4.2.3, §4.2.4, §4.3.1: the random identifies a
/// `HelloRetryRequest` first; without `supported_versions` it is refused
/// (`missing_extension`), never read as a TLS 1.2 `ServerHello`, even by a
/// client that also offers TLS 1.2.
#[test]
fn hello_retry_request_without_supported_versions() {
    let ca = Ca::new("Test CA");
    let (cc, _) = configs(&ca);
    let cc = cc
        .with_protocol_versions(&[ProtocolVersion::Tls13, ProtocolVersion::Tls12])
        .unwrap();
    let mut c = ClientConnection::new(Arc::new(cc), HOST).unwrap();
    let wire = c.take_tls();
    let ch = ClientHello::decode(&client_hello_message(&wire)[4..]).unwrap();
    let mut e = Extensions::new();
    e.push_with(typ::KEY_SHARE, |w| {
        w.u16(NamedGroup::Secp384r1.to_u16());
        Ok(())
    })
    .unwrap();
    let mut msg = Vec::new();
    ServerHello {
        legacy_version: 0x0303,
        random: HELLO_RETRY_RANDOM,
        session_id: ch.session_id,
        cipher_suite: 0x1301,
        compression_method: 0,
        extensions: e,
    }
    .encode(&mut msg)
    .unwrap();
    let mut rec = vec![22, 3, 3, 0, msg.len() as u8];
    rec.extend_from_slice(&msg);
    c.read_tls(&rec);
    assert_eq!(
        c.process().unwrap_err().alert(),
        Some(AlertDescription::MissingExtension)
    );
}

/// RFC 9846 §4.3.7: `supported_groups` never repeats a group, whatever the
/// configured list; key shares are not repeated either.
#[test]
fn supported_groups_without_duplicates() {
    let ca = Ca::new("Test CA");
    let (cc, _) = configs(&ca);
    let cc = cc
        .with_groups(
            &[
                NamedGroup::X25519,
                NamedGroup::Secp256r1,
                NamedGroup::X25519,
            ],
            &[NamedGroup::X25519, NamedGroup::X25519],
        )
        .unwrap();
    let mut c = ClientConnection::new(Arc::new(cc), HOST).unwrap();
    let wire = c.take_tls();
    let ch = ClientHello::decode(&client_hello_message(&wire)[4..]).unwrap();
    let groups = ext::u16_list(
        ch.extensions.get(typ::SUPPORTED_GROUPS).unwrap(),
        LenPrefix::U16,
    )
    .unwrap();
    // First entry: GREASE (RFC 8701).
    assert_eq!(
        groups[1..],
        [NamedGroup::X25519.to_u16(), NamedGroup::Secp256r1.to_u16()]
    );
    let shares = ext::key_share_client(ch.extensions.get(typ::KEY_SHARE).unwrap()).unwrap();
    let x25519 = shares
        .iter()
        .filter(|(g, _)| *g == NamedGroup::X25519.to_u16())
        .count();
    assert_eq!(x25519, 1);
}

/// Key shares of a `ClientHello` (GREASE excluded).
fn client_shares(wire: &[u8]) -> Vec<Vec<u8>> {
    let ch = ClientHello::decode(&client_hello_message(wire)[4..]).unwrap();
    ext::key_share_client(ch.extensions.get(typ::KEY_SHARE).unwrap())
        .unwrap()
        .into_iter()
        .filter(|(_, k)| k.len() > 1)
        .map(|(_, k)| k.to_vec())
        .collect()
}

/// Key share of a `ServerHello` (first record of the server's flight).
fn server_share(wire: &[u8]) -> Vec<u8> {
    let sh = ServerHello::decode(&client_hello_message(wire)[4..]).unwrap();
    ext::key_share_server(sh.extensions.get(typ::KEY_SHARE).unwrap())
        .unwrap()
        .1
        .to_vec()
}

/// RFC 9846 §4.3.8: key shares are never reused across connections, on
/// either side.
#[test]
fn key_shares_are_fresh_per_connection() {
    let ca = Ca::new("Test CA");
    let (cc, sc) = configs(&ca);
    let (cc, sc) = (Arc::new(cc), Arc::new(sc));
    let mut seen_c = Vec::new();
    let mut seen_s = Vec::new();
    for _ in 0..3 {
        let mut c = ClientConnection::new(Arc::clone(&cc), HOST).unwrap();
        let mut s = ServerConnection::new(Arc::clone(&sc));
        let ch = c.take_tls();
        seen_c.extend(client_shares(&ch));
        s.read_tls(&ch);
        s.process().unwrap();
        seen_s.push(server_share(&s.take_tls()));
    }
    for seen in [seen_c, seen_s] {
        for (i, a) in seen.iter().enumerate() {
            assert!(seen[i + 1..].iter().all(|b| b != a), "share reused");
        }
    }
}

/// RFC 9846 §4.7.1: the server issues tickets only to a client whose hello
/// carries a suitable `psk_key_exchange_modes`. The client's
/// `ClientHello` is rewritten without the extension (its transcript too,
/// so that the handshake still completes).
#[test]
fn tickets_only_with_psk_key_exchange_modes() {
    let ca = Ca::new("Test CA");
    for keep_modes in [true, false] {
        let (cc, sc) = configs(&ca);
        let sc = sc
            .with_session_tickets(Arc::new(AeadTicketer::new(3600).unwrap()), 2)
            .unwrap();
        let mut c = ClientConnection::new(Arc::new(cc), HOST).unwrap();
        let mut s = ServerConnection::new(Arc::new(sc));
        let wire = c.take_tls();
        let msg = client_hello_message(&wire).to_vec();
        let mut ch = ClientHello::decode(&msg[4..]).unwrap();
        let mut e = Extensions::new();
        for t in ch.extensions.types() {
            if keep_modes || t != typ::PSK_KEY_EXCHANGE_MODES {
                let d = ch.extensions.get(t).unwrap().to_vec();
                e.push_with(t, |w| {
                    w.bytes(&d);
                    Ok(())
                })
                .unwrap();
            }
        }
        ch.extensions = e;
        let mut new = Vec::new();
        ch.encode(&mut new).unwrap();
        match &mut c.state {
            State::ServerHello(w) => {
                w.transcript = Transcript::default();
                w.transcript.add(&new).unwrap();
            }
            _ => panic!("client waiting for the ServerHello"),
        }
        let mut rec = vec![22, 3, 1];
        rec.extend_from_slice(&u16::try_from(new.len()).unwrap().to_be_bytes());
        rec.extend_from_slice(&new);
        s.read_tls(&rec);
        s.process().unwrap();
        let (rc, rs) = pump(&mut c, &mut s);
        rc.unwrap();
        rs.unwrap();
        assert!(!c.is_handshaking() && !s.is_handshaking());
        assert_eq!(c.take_sessions().len(), if keep_modes { 2 } else { 0 });
    }
}

/// RFC 9846 §4.4.2: a server authenticating with an external PSK does not
/// request a certificate, in the handshake or after it.
#[test]
fn external_psk_excludes_certificate_requests() {
    let ca = Ca::new("Test CA");
    let psk = || ExternalPsk::new(b"id", &[7; 32], DigestAlgorithm::Sha256).unwrap();
    let (cc, sc) = configs(&ca);
    let cc = cc
        .with_external_psk(psk())
        .with_post_handshake_auth()
        .with_client_auth(ca.certified(Kind::Ed25519, "DNS:c.example", "clientAuth"));
    let verifier = Arc::new(WebPkiVerifier::new(ca.store()));
    let sc = sc
        .with_external_psks(Arc::new(vec![psk()]))
        .with_client_auth(verifier.clone());
    let (_, mut s) = connected(cc, sc);
    assert_eq!(s.external_psk_identity(), Some(&b"id"[..]));
    assert!(s.peer_certificates().is_empty());
    assert!(matches!(
        s.request_client_auth(verifier, &[]),
        Err(Error::InvalidConfig(_))
    ));
}

/// Alerts received by one side.
#[derive(Default)]
struct Alerts(Mutex<Vec<Vec<u8>>>);

impl MessageObserver for Alerts {
    fn message(&self, sent: bool, content_type: u8, message: &[u8]) {
        if !sent && content_type == CONTENT_ALERT {
            self.0.lock().unwrap().push(message.to_vec());
        }
    }
}

/// RFC 9846 §6.1: `close_notify` goes out at the warning level;
/// `user_canceled` is ignored and reading continues until `close_notify`.
#[test]
fn closure_alerts() {
    let ca = Ca::new("Test CA");
    let (cc, sc) = configs(&ca);
    let seen = Arc::new(Alerts::default());
    let cc = cc.with_message_observer(seen.clone());
    let (mut c, mut s) = connected(cc, sc);
    s.core
        .send_alert(Alert::warning(AlertDescription::UserCanceled))
        .unwrap();
    s.send(b"after user_canceled").unwrap();
    s.close().unwrap();
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    let mut buf = [0u8; 64];
    let n = c.recv(&mut buf);
    assert_eq!(&buf[..n], b"after user_canceled");
    assert!(c.peer_has_closed());
    assert_eq!(*seen.0.lock().unwrap(), [vec![1, 90], vec![1, 0]]);
}

/// RFC 9846 §6.2: `general_error` (117) is recognised on receipt.
#[test]
fn general_error_alert_is_recognised() {
    let ca = Ca::new("Test CA");
    let (cc, sc) = configs(&ca);
    let (mut c, mut s) = connected(cc, sc);
    s.core
        .send_alert(Alert::fatal(AlertDescription::GeneralError))
        .unwrap();
    c.read_tls(&s.take_tls());
    assert_eq!(
        c.process().unwrap_err(),
        Error::AlertReceived(AlertDescription::GeneralError)
    );
}

/// RFC 9846 §7.5: in TLS 1.3 an absent context and an empty context give
/// the same exporter output (RFC 5705 kept them apart in TLS 1.2).
#[test]
fn exporter_without_context_equals_empty_context() {
    let ca = Ca::new("Test CA");
    let (cc, sc) = configs(&ca);
    let (c, s) = connected(cc, sc);
    let (mut a, mut b, mut d) = ([0u8; 32], [0u8; 32], [0u8; 32]);
    c.export_keying_material(b"EXPORTER-test", None, &mut a)
        .unwrap();
    s.export_keying_material(b"EXPORTER-test", Some(&[]), &mut b)
        .unwrap();
    c.export_keying_material(b"EXPORTER-test", Some(b"x"), &mut d)
        .unwrap();
    assert_eq!(a, b);
    assert_ne!(a, d);
}

/// RFC 9846 §4.5.1.2: `server_name` is sent when the server is identified
/// by name, not for an IP address (RFC 6066 §3).
#[test]
fn server_name_only_for_names() {
    let ca = Ca::new("Test CA");
    for (target, sni) in [(HOST, true), ("192.0.2.1", false), ("2001:db8::1", false)] {
        let (cc, _) = configs(&ca);
        let mut c = ClientConnection::new(Arc::new(cc), target).unwrap();
        let wire = c.take_tls();
        let ch = ClientHello::decode(&client_hello_message(&wire)[4..]).unwrap();
        assert_eq!(ch.extensions.contains(typ::SERVER_NAME), sni, "{target}");
    }
}
