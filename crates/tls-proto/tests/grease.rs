//! GREASE (RFC 8701) in the OpenTLS `ClientHello`, in memory: reserved
//! values in every list (suites, groups, key share, signature schemes,
//! versions, PSK modes, two extensions), drawn per connection, unchanged
//! in the second `ClientHello` after a `HelloRetryRequest` (without the
//! GREASE key share), accepted and never selected by the OpenTLS server,
//! TLS 1.3 and hardened TLS 1.2, with ECH GREASE and a ticket offer.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

mod common;

use common::{Ca, Kind, pump};
use std::sync::{Arc, Mutex};
use tls_proto::Error;
use tls_proto::client::ClientConnection;
use tls_proto::codec::{LenPrefix, Reader};
use tls_proto::config::{ClientConfig, ServerConfig};
use tls_proto::handshake::ext::{self, typ};
use tls_proto::handshake::msgs::ClientHello;
use tls_proto::hooks::ClientHelloHook;
use tls_proto::kx::NamedGroup;
use tls_proto::server::ServerConnection;
use tls_proto::sign::SingleCert;
use tls_proto::suites::ProtocolVersion;
use tls_proto::ticket::AeadTicketer;
use tls_proto::verify::WebPkiVerifier;

const HOST: &str = "serveur.example";

fn is_grease(v: u16) -> bool {
    v & 0x0f0f == 0x0a0a && (v >> 8) == (v & 0xff)
}

fn is_grease_mode(v: u8) -> bool {
    v >= 0x0b && (v - 0x0b).is_multiple_of(0x1f)
}

/// What a `ClientHello` carries: suites, extensions (type, content).
#[derive(Clone, Debug)]
struct Seen {
    suites: Vec<u16>,
    exts: Vec<(u16, Vec<u8>)>,
}

impl Seen {
    fn get(&self, t: u16) -> Option<&[u8]> {
        self.exts
            .iter()
            .find(|(k, _)| *k == t)
            .map(|(_, d)| d.as_slice())
    }

    fn u16s(&self, t: u16, prefix: LenPrefix) -> Vec<u16> {
        ext::u16_list(self.get(t).unwrap(), prefix).unwrap()
    }

    fn grease_exts(&self) -> Vec<(u16, Vec<u8>)> {
        self.exts
            .iter()
            .filter(|(t, _)| is_grease(*t))
            .cloned()
            .collect()
    }

    /// GREASE values of every list, in a comparable form.
    fn grease_values(&self) -> (u16, u16, u16, Option<u16>, Vec<u16>) {
        let one = |l: Vec<u16>| {
            let g: Vec<u16> = l.into_iter().filter(|v| is_grease(*v)).collect();
            assert_eq!(g.len(), 1, "exactly one GREASE value");
            g[0]
        };
        let versions = self
            .get(typ::SUPPORTED_VERSIONS)
            .map(|_| one(self.u16s(typ::SUPPORTED_VERSIONS, LenPrefix::U8)));
        (
            one(self.suites.clone()),
            one(self.u16s(typ::SUPPORTED_GROUPS, LenPrefix::U16)),
            one(self.u16s(typ::SIGNATURE_ALGORITHMS, LenPrefix::U16)),
            versions,
            self.grease_exts().iter().map(|(t, _)| *t).collect(),
        )
    }
}

#[derive(Default)]
struct Hook(Mutex<Vec<Seen>>);

impl ClientHelloHook for Hook {
    fn client_hello(&self, hello: &ClientHello<'_>) -> Result<(), Error> {
        let exts = hello
            .extensions
            .types()
            .map(|t| (t, hello.extensions.get(t).unwrap_or_default().to_vec()))
            .collect();
        self.0.lock().unwrap().push(Seen {
            suites: hello.cipher_suites.clone(),
            exts,
        });
        Ok(())
    }
}

fn server(ca: &Ca, hook: &Arc<Hook>) -> ServerConfig {
    let cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    ServerConfig::new(Arc::new(SingleCert(cert))).with_client_hello_hook(Arc::clone(hook) as _)
}

fn client(ca: &Ca) -> ClientConfig {
    ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())))
}

fn connect(
    cc: ClientConfig,
    sc: ServerConfig,
) -> (ClientConnection, ServerConnection, Result<(), Error>) {
    let mut c = ClientConnection::new(Arc::new(cc), HOST).unwrap();
    let mut s = ServerConnection::new(Arc::new(sc));
    let (rc, rs) = pump(&mut c, &mut s);
    rs.unwrap();
    (c, s, rc)
}

/// Checks the GREASE layout of a TLS 1.3 first `ClientHello`.
fn check_tls13_first(h: &Seen) {
    assert!(is_grease(h.suites[0]), "GREASE suite first");
    let groups = h.u16s(typ::SUPPORTED_GROUPS, LenPrefix::U16);
    assert!(is_grease(groups[0]), "GREASE group first");
    let schemes = h.u16s(typ::SIGNATURE_ALGORITHMS, LenPrefix::U16);
    assert!(is_grease(schemes[0]), "GREASE signature scheme first");
    let versions = h.u16s(typ::SUPPORTED_VERSIONS, LenPrefix::U8);
    assert!(is_grease(versions[0]), "GREASE version first");
    let shares = ext::key_share_client(h.get(typ::KEY_SHARE).unwrap()).unwrap();
    assert_eq!(shares[0], (groups[0], &[0u8][..]), "1-byte GREASE share");
    let mut r = Reader::new(h.get(typ::PSK_KEY_EXCHANGE_MODES).unwrap());
    let modes = r.bytes(LenPrefix::U8, 1, 255).unwrap();
    assert_eq!(modes.len(), 2);
    assert_eq!(modes[0], ext::PSK_DHE_KE);
    assert!(is_grease_mode(modes[1]));
    // Two GREASE extensions: empty one first, one byte later, distinct.
    let g = h.grease_exts();
    assert_eq!(g.len(), 2);
    assert_ne!(g[0].0, g[1].0);
    assert_eq!(h.exts[0], (g[0].0, Vec::new()));
    assert_eq!(g[1].1, [0]);
    // ALPN is never GREASEd (BoringSSL behaviour).
    if let Some(a) = h.get(typ::ALPN) {
        assert!(
            !a.windows(3)
                .any(|w| w[0] == 2 && w[1] == w[2] && is_grease(u16::from_be_bytes([w[1], w[2]])))
        );
    }
}

#[test]
fn tls13_client_hello_is_greased_and_accepted() {
    let ca = Ca::new("GREASE CA");
    let hook = Arc::new(Hook::default());
    let cc = client(&ca).with_alpn(&[b"h2", b"http/1.1"]).unwrap();
    let (c, s, rc) = connect(cc, server(&ca, &hook));
    rc.unwrap();
    let seen = hook.0.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    check_tls13_first(&seen[0]);
    // Nothing GREASE negotiated.
    for x in [
        c.cipher_suite().unwrap().to_u16(),
        s.cipher_suite().unwrap().to_u16(),
    ] {
        assert!(!is_grease(x));
    }
    assert!(!is_grease(c.key_exchange_group().unwrap().to_u16()));
    assert_eq!(c.alpn_protocol(), None);
}

#[test]
fn values_drawn_per_connection() {
    let ca = Ca::new("GREASE CA");
    let hook = Arc::new(Hook::default());
    let sc = server(&ca, &hook);
    for _ in 0..12 {
        let (_, _, rc) = connect(client(&ca), sc.clone());
        rc.unwrap();
    }
    let seen = hook.0.lock().unwrap();
    let first = seen[0].grease_values();
    assert!(
        seen.iter().any(|h| h.grease_values() != first),
        "GREASE values vary between connections"
    );
}

#[test]
fn hello_retry_request_keeps_grease_values() {
    let ca = Ca::new("GREASE CA");
    let hook = Arc::new(Hook::default());
    let cc = client(&ca)
        .with_groups(
            &[NamedGroup::X25519, NamedGroup::Secp256r1],
            &[NamedGroup::X25519],
        )
        .unwrap();
    let sc = server(&ca, &hook)
        .with_groups(&[NamedGroup::Secp256r1])
        .unwrap();
    let (c, _, rc) = connect(cc, sc);
    rc.unwrap();
    assert_eq!(c.key_exchange_group(), Some(NamedGroup::Secp256r1));
    let seen = hook.0.lock().unwrap().clone();
    assert_eq!(seen.len(), 2, "HelloRetryRequest happened");
    check_tls13_first(&seen[0]);
    assert_eq!(seen[0].grease_values(), seen[1].grease_values());
    assert_eq!(seen[0].grease_exts(), seen[1].grease_exts());
    assert_eq!(
        seen[0].get(typ::PSK_KEY_EXCHANGE_MODES),
        seen[1].get(typ::PSK_KEY_EXCHANGE_MODES)
    );
    // Second ClientHello: only the requested share (RFC 8446 §4.1.2).
    let shares = ext::key_share_client(seen[1].get(typ::KEY_SHARE).unwrap()).unwrap();
    assert_eq!(shares.len(), 1);
    assert_eq!(shares[0].0, NamedGroup::Secp256r1.to_u16());
}

#[test]
fn tls12_client_hello_is_greased_and_accepted() {
    let ca = Ca::new("GREASE CA");
    let only12 = [ProtocolVersion::Tls12];
    let hook = Arc::new(Hook::default());
    let cc = client(&ca).with_protocol_versions(&only12).unwrap();
    let sc = server(&ca, &hook).with_protocol_versions(&only12).unwrap();
    let (c, _, rc) = connect(cc, sc);
    rc.unwrap();
    assert!(!is_grease(c.cipher_suite().unwrap().to_u16()));
    let seen = hook.0.lock().unwrap().clone();
    let h = &seen[0];
    assert!(h.get(typ::SUPPORTED_VERSIONS).is_none());
    assert!(h.get(typ::KEY_SHARE).is_none());
    let (suite, group, scheme, versions, exts) = h.grease_values();
    assert!(is_grease(suite) && is_grease(group) && is_grease(scheme));
    assert_eq!(versions, None);
    assert_eq!(exts.len(), 2);
    // TLS 1.2 + 1.3 client against a TLS 1.2 server.
    let hook = Arc::new(Hook::default());
    let cc = client(&ca)
        .with_protocol_versions(&[ProtocolVersion::Tls12, ProtocolVersion::Tls13])
        .unwrap();
    let sc = server(&ca, &hook).with_protocol_versions(&only12).unwrap();
    let (_, _, rc) = connect(cc, sc);
    rc.unwrap();
}

#[test]
fn grease_with_ech_grease_and_resumption() {
    let ca = Ca::new("GREASE CA");
    let hook = Arc::new(Hook::default());
    let sc = server(&ca, &hook)
        .with_session_tickets(Arc::new(AeadTicketer::new(3600).unwrap()), 1)
        .unwrap();
    let cc = Arc::new(client(&ca).with_ech_grease());
    let mut c = ClientConnection::new(Arc::clone(&cc), HOST).unwrap();
    let mut s = ServerConnection::new(Arc::new(sc.clone()));
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    let session = c.take_sessions().pop().unwrap();
    let mut c = ClientConnection::with_session(cc, HOST, Some(session)).unwrap();
    let mut s = ServerConnection::new(Arc::new(sc));
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    let seen = hook.0.lock().unwrap().clone();
    assert_eq!(seen.len(), 2);
    for h in &seen {
        check_tls13_first(h);
        assert!(h.get(tls_proto::ech::ECH_EXT).is_some(), "ECH GREASE kept");
    }
    // pre_shared_key still last, the one-byte GREASE extension before it.
    let last = &seen[1].exts;
    assert_eq!(last.last().unwrap().0, typ::PRE_SHARED_KEY);
}

/// The server's `ServerHello` rewritten by `edit` (GREASE of the client
/// `seen`): the client must fail (RFC 8701 §3.1).
fn server_selects(edit: impl FnOnce(&Seen, &mut u16, &mut Vec<(u16, Vec<u8>)>)) -> Error {
    use tls_proto::handshake::ext::Extensions;
    use tls_proto::handshake::msgs::ServerHello;
    use tls_proto::handshake::split_message;
    use tls_proto::record::{ContentType, split_record, write_plaintext};
    let ca = Ca::new("GREASE CA");
    let hook = Arc::new(Hook::default());
    let mut c = ClientConnection::new(Arc::new(client(&ca)), HOST).unwrap();
    let mut s = ServerConnection::new(Arc::new(server(&ca, &hook)));
    s.read_tls(&c.take_tls());
    s.process().unwrap();
    let seen = hook.0.lock().unwrap()[0].clone();
    let flight = s.take_tls();
    let (h, n) = split_record(&flight, 1 << 15).unwrap().unwrap();
    assert_eq!(h.content_type, ContentType::Handshake);
    let (_, body) = split_message(&flight[5..n]).unwrap();
    let sh = ServerHello::decode(body).unwrap();
    let mut suite = sh.cipher_suite;
    let mut list: Vec<(u16, Vec<u8>)> = sh
        .extensions
        .types()
        .map(|t| (t, sh.extensions.get(t).unwrap().to_vec()))
        .collect();
    edit(&seen, &mut suite, &mut list);
    let mut e = Extensions::new();
    for (t, d) in list {
        e.push_with(t, |w| {
            w.bytes(&d);
            Ok(())
        })
        .unwrap();
    }
    let sh2 = ServerHello {
        cipher_suite: suite,
        extensions: e,
        ..sh
    };
    let mut m = Vec::new();
    sh2.encode(&mut m).unwrap();
    let mut rec = Vec::new();
    write_plaintext(ContentType::Handshake, 0x0303, &m, &mut rec).unwrap();
    c.read_tls(&rec);
    c.process().unwrap_err()
}

#[test]
fn client_refuses_a_grease_value_selected_by_the_server() {
    // Cipher suite.
    let e = server_selects(|seen, suite, _| *suite = seen.grease_values().0);
    assert!(e.alert().is_some(), "{e:?}");
    // Version.
    let e = server_selects(|seen, _, list| {
        let v = seen.grease_values().3.unwrap();
        for (t, d) in list.iter_mut() {
            if *t == typ::SUPPORTED_VERSIONS {
                *d = v.to_be_bytes().to_vec();
            }
        }
    });
    assert!(e.alert().is_some(), "{e:?}");
    // Key share group.
    let e = server_selects(|seen, _, list| {
        let g = seen.grease_values().1;
        for (t, d) in list.iter_mut() {
            if *t == typ::KEY_SHARE {
                d[..2].copy_from_slice(&g.to_be_bytes());
            }
        }
    });
    assert!(e.alert().is_some(), "{e:?}");
    // GREASE extension echoed.
    let e = server_selects(|seen, _, list| {
        list.push((seen.grease_values().4[0], Vec::new()));
    });
    assert_eq!(
        e.alert(),
        Some(tls_proto::alert::AlertDescription::UnsupportedExtension)
    );
}
