//! Full TLS 1.3 handshakes between the OpenTLS client and
//! server, in memory: suites, groups (hybrids included),
//! `HelloRetryRequest`, key families, ALPN, client
//! authentication, `KeyUpdate`, closure, and refusals (unknown CA, mismatched
//! name, expired certificate, tampered record).

#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

mod common;

use common::{Ca, Kind, pump};
use std::sync::Arc;
use tls_proto::alert::AlertDescription;
use tls_proto::client::ClientConnection;
use tls_proto::config::{ClientConfig, ServerConfig};
use tls_proto::kx::NamedGroup;
use tls_proto::server::ServerConnection;
use tls_proto::sign::SingleCert;
use tls_proto::suites::CipherSuite;
use tls_proto::verify::WebPkiVerifier;
use tls_proto::{CertificateError, Error};

const HOST: &str = "serveur.example";
const SERVER_AUTH: &str = "serverAuth";

fn configs(ca: &Ca, kind: Kind) -> (ClientConfig, ServerConfig) {
    let cert = ca.certified(kind, &format!("DNS:{HOST}"), SERVER_AUTH);
    let client = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())));
    let server = ServerConfig::new(Arc::new(SingleCert(cert)));
    (client, server)
}

fn connect(
    client: ClientConfig,
    server: ServerConfig,
    host: &str,
) -> (
    ClientConnection,
    ServerConnection,
    Result<(), Error>,
    Result<(), Error>,
) {
    let mut c = ClientConnection::new(Arc::new(client), host).unwrap();
    let mut s = ServerConnection::new(Arc::new(server));
    let (rc, rs) = pump(&mut c, &mut s);
    (c, s, rc, rs)
}

fn exchange(c: &mut ClientConnection, s: &mut ServerConnection, len: usize) {
    let data: Vec<u8> = (0..len).map(|i| i as u8).collect();
    c.send(&data).unwrap();
    s.send(&data).unwrap();
    let (rc, rs) = pump(c, s);
    rc.unwrap();
    rs.unwrap();
    let mut got = vec![0u8; len + 1];
    let mut n = 0;
    while n < len {
        let k = s.recv(&mut got[n..]);
        assert!(k > 0, "incomplete server data");
        n += k;
        let (a, b) = pump(c, s);
        a.unwrap();
        b.unwrap();
    }
    assert_eq!(&got[..len], &data[..]);
    let mut n = 0;
    while n < len {
        let k = c.recv(&mut got[n..]);
        assert!(k > 0, "incomplete client data");
        n += k;
        let (a, b) = pump(c, s);
        a.unwrap();
        b.unwrap();
    }
    assert_eq!(&got[..len], &data[..]);
}

#[test]
fn default_handshake_uses_hybrid_group() {
    let ca = Ca::new("Test CA");
    let (cc, sc) = configs(&ca, Kind::P256);
    let (mut c, mut s, rc, rs) = connect(cc, sc, HOST);
    rc.unwrap();
    rs.unwrap();
    assert!(!c.is_handshaking() && !s.is_handshaking());
    assert_eq!(c.key_exchange_group(), Some(NamedGroup::X25519MlKem768));
    assert_eq!(s.key_exchange_group(), Some(NamedGroup::X25519MlKem768));
    assert_eq!(c.cipher_suite(), Some(CipherSuite::Tls13Aes128GcmSha256));
    assert_eq!(s.server_name(), Some(HOST));
    assert_eq!(c.peer_certificates().len(), 1);
    exchange(&mut c, &mut s, 100);
    // Identical exporter on both sides.
    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    c.export_keying_material(b"EXPERIMENTAL test", Some(b"ctx"), &mut a)
        .unwrap();
    s.export_keying_material(b"EXPERIMENTAL test", Some(b"ctx"), &mut b)
        .unwrap();
    assert_eq!(a, b);
}

#[test]
fn every_suite_and_key_family() {
    let ca = Ca::new("Test CA");
    for kind in [Kind::P256, Kind::P384, Kind::Ed25519, Kind::MlDsa65] {
        for suite in CipherSuite::TLS13 {
            let (cc, sc) = configs(&ca, kind);
            let cc = cc.with_cipher_suites(&[suite]).unwrap();
            let (mut c, mut s, rc, rs) = connect(cc, sc, HOST);
            rc.unwrap();
            rs.unwrap();
            assert_eq!(s.cipher_suite(), Some(suite), "{kind:?}");
            exchange(&mut c, &mut s, 40_000);
        }
    }
}

#[test]
fn hello_retry_request_to_common_group() {
    let ca = Ca::new("Test CA");
    let (cc, sc) = configs(&ca, Kind::Ed25519);
    let cc = cc
        .with_groups(
            &[NamedGroup::X25519, NamedGroup::Secp384r1],
            &[NamedGroup::X25519],
        )
        .unwrap();
    let sc = sc.with_groups(&[NamedGroup::Secp384r1]).unwrap();
    let (mut c, mut s, rc, rs) = connect(cc, sc, HOST);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.key_exchange_group(), Some(NamedGroup::Secp384r1));
    exchange(&mut c, &mut s, 10);
}

/// Pure ML-KEM groups (draft-ietf-tls-mlkem) and `MLKEM1024X448`
/// (draft-preussmattsson-tls-mlkem1024-x448): direct key share, then
/// `HelloRetryRequest` from a classical share to the configured group.
#[test]
fn pure_mlkem_and_x448_hybrid_groups() {
    let ca = Ca::new("Test CA");
    for g in [
        NamedGroup::MlKem512,
        NamedGroup::MlKem768,
        NamedGroup::MlKem1024,
        NamedGroup::MlKem1024X448,
    ] {
        // Share sent directly.
        let (cc, sc) = configs(&ca, Kind::Ed25519);
        let cc = cc.with_groups(&[g], &[g]).unwrap();
        let sc = sc.with_groups(&[g]).unwrap();
        let (mut c, mut s, rc, rs) = connect(cc, sc, HOST);
        rc.unwrap();
        rs.unwrap();
        assert_eq!(c.key_exchange_group(), Some(g));
        assert_eq!(s.key_exchange_group(), Some(g));
        exchange(&mut c, &mut s, 10);
        // `HelloRetryRequest`: the client only sent an X25519 share.
        let (cc, sc) = configs(&ca, Kind::Ed25519);
        let cc = cc
            .with_groups(&[NamedGroup::X25519, g], &[NamedGroup::X25519])
            .unwrap();
        let sc = sc.with_groups(&[g]).unwrap();
        let (mut c, mut s, rc, rs) = connect(cc, sc, HOST);
        rc.unwrap();
        rs.unwrap();
        assert_eq!(c.key_exchange_group(), Some(g), "HRR {g:?}");
        exchange(&mut c, &mut s, 10);
    }
    // Default client against a server restricted to MLKEM768: the
    // default list does not offer pure ML-KEM, so no common group.
    let (cc, sc) = configs(&ca, Kind::Ed25519);
    let sc = sc.with_groups(&[NamedGroup::MlKem768]).unwrap();
    let (_, _, _, rs) = connect(cc, sc, HOST);
    assert_eq!(
        rs.unwrap_err().alert(),
        Some(AlertDescription::HandshakeFailure)
    );
}

/// Experimental HQC groups (draft-preussmattsson-tls-hqckem-03,
/// private-use code points, decisions.md §1.36): direct key share and
/// `HelloRetryRequest` for each of the nine; a server without them ignores
/// an HQC share; a default client never offers them.
#[test]
fn experimental_hqc_groups() {
    let ca = Ca::new("Test CA");
    for (g, _) in tls_proto::kx::HQC_GROUPS {
        let (cc, sc) = configs(&ca, Kind::Ed25519);
        let cc = cc.with_groups(&[g], &[g]).unwrap();
        let sc = sc.with_groups(&[g]).unwrap();
        let (mut c, mut s, rc, rs) = connect(cc, sc, HOST);
        rc.unwrap();
        rs.unwrap();
        assert_eq!(c.key_exchange_group(), Some(g));
        assert_eq!(s.key_exchange_group(), Some(g));
        exchange(&mut c, &mut s, 10);
        // `HelloRetryRequest` from an X25519 share.
        let (cc, sc) = configs(&ca, Kind::Ed25519);
        let cc = cc
            .with_groups(&[NamedGroup::X25519, g], &[NamedGroup::X25519])
            .unwrap();
        let sc = sc.with_groups(&[g]).unwrap();
        let (mut c, mut s, rc, rs) = connect(cc, sc, HOST);
        rc.unwrap();
        rs.unwrap();
        assert_eq!(c.key_exchange_group(), Some(g), "HRR {g:?}");
        exchange(&mut c, &mut s, 10);
    }
    // Two of the largest shares in one `ClientHello` (beyond one record).
    let (big1, big2) = (
        NamedGroup::HqcKem256MlKem1024X448,
        NamedGroup::HqcKem256MlKem1024,
    );
    let (cc, sc) = configs(&ca, Kind::Ed25519);
    let cc = cc.with_groups(&[big1, big2], &[big1, big2]).unwrap();
    let sc = sc.with_groups(&[big2]).unwrap();
    let (mut c, mut s, rc, rs) = connect(cc, sc, HOST);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(s.key_exchange_group(), Some(big2));
    exchange(&mut c, &mut s, 10);
    // Server with the default groups: the HQC share is ignored, HRR to a
    // group it accepts.
    let (cc, sc) = configs(&ca, Kind::Ed25519);
    let cc = cc
        .with_groups(
            &[NamedGroup::HqcKem128, NamedGroup::X25519],
            &[NamedGroup::HqcKem128],
        )
        .unwrap();
    let (_, s, rc, rs) = connect(cc, sc, HOST);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(s.key_exchange_group(), Some(NamedGroup::X25519));
    // Only HQC on the client, default server: no common group.
    let (cc, sc) = configs(&ca, Kind::Ed25519);
    let cc = cc
        .with_groups(&[NamedGroup::HqcKem192], &[NamedGroup::HqcKem192])
        .unwrap();
    let (_, _, _, rs) = connect(cc, sc, HOST);
    assert_eq!(
        rs.unwrap_err().alert(),
        Some(AlertDescription::HandshakeFailure)
    );
    // Default client against an HQC-only server: never offered.
    let (cc, sc) = configs(&ca, Kind::Ed25519);
    let sc = sc.with_groups(&[NamedGroup::HqcKem192X25519]).unwrap();
    let (_, _, _, rs) = connect(cc, sc, HOST);
    assert_eq!(
        rs.unwrap_err().alert(),
        Some(AlertDescription::HandshakeFailure)
    );
}

/// TLS 1.2 has no post-quantum key exchange: a configuration with only
/// pure ML-KEM (or X448 hybrid) groups cannot enable it.
#[test]
fn tls12_refused_with_only_pure_mlkem_groups() {
    use tls_proto::suites::ProtocolVersion;
    let ca = Ca::new("Test CA");
    let (cc, sc) = configs(&ca, Kind::Ed25519);
    let both = [ProtocolVersion::Tls12, ProtocolVersion::Tls13];
    for g in [
        NamedGroup::MlKem768,
        NamedGroup::MlKem1024X448,
        NamedGroup::HqcKem128,
        NamedGroup::HqcKem256X448,
    ] {
        let c = cc.clone().with_groups(&[g], &[g]).unwrap();
        assert!(matches!(
            c.with_protocol_versions(&both),
            Err(Error::InvalidConfig(_))
        ));
        let s = sc.clone().with_groups(&[g]).unwrap();
        assert!(matches!(
            s.with_protocol_versions(&both),
            Err(Error::InvalidConfig(_))
        ));
    }
}

#[test]
fn no_common_group_fails() {
    let ca = Ca::new("Test CA");
    let (cc, sc) = configs(&ca, Kind::Ed25519);
    let cc = cc
        .with_groups(&[NamedGroup::X25519], &[NamedGroup::X25519])
        .unwrap();
    let sc = sc.with_groups(&[NamedGroup::X448]).unwrap();
    let (_, _, rc, rs) = connect(cc, sc, HOST);
    assert_eq!(
        rs.unwrap_err().alert(),
        Some(AlertDescription::HandshakeFailure)
    );
    assert_eq!(
        rc.unwrap_err(),
        Error::AlertReceived(AlertDescription::HandshakeFailure)
    );
}

#[test]
fn alpn_negotiation() {
    let ca = Ca::new("Test CA");
    let (cc, sc) = configs(&ca, Kind::P256);
    let cc = cc.with_alpn(&[b"h2", b"http/1.1"]).unwrap();
    let sc2 = sc.clone().with_alpn(&[b"http/1.1"]).unwrap();
    let (c, s, rc, rs) = connect(cc.clone(), sc2, HOST);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.alpn_protocol(), Some(&b"http/1.1"[..]));
    assert_eq!(s.alpn_protocol(), Some(&b"http/1.1"[..]));
    let sc3 = sc.with_alpn(&[b"spdy/3"]).unwrap();
    let (_, _, rc, rs) = connect(cc, sc3, HOST);
    assert_eq!(
        rs.unwrap_err().alert(),
        Some(AlertDescription::NoApplicationProtocol)
    );
    assert!(rc.is_err());
}

#[test]
fn certificate_failures() {
    let ca = Ca::new("Test CA");
    let other = Ca::new("Other CA");
    // Unknown CA.
    let cert = other.certified(Kind::P256, &format!("DNS:{HOST}"), SERVER_AUTH);
    let cc = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())));
    let sc = ServerConfig::new(Arc::new(SingleCert(cert)));
    let (_, _, rc, rs) = connect(cc.clone(), sc, HOST);
    let e = rc.unwrap_err();
    assert_eq!(e.alert(), Some(AlertDescription::UnknownCa));
    assert_eq!(e.certificate_error(), Some(CertificateError::UnknownIssuer));
    assert_eq!(
        rs.unwrap_err(),
        Error::AlertReceived(AlertDescription::UnknownCa)
    );
    // Mismatched name.
    let (cc2, sc2) = configs(&ca, Kind::P256);
    let (_, _, rc, _) = connect(cc2, sc2, "autre.example");
    let e = rc.unwrap_err();
    // Typed reason; the alert stays `bad_certificate` (42).
    assert_eq!(e.alert(), Some(AlertDescription::BadCertificate));
    assert_eq!(e.certificate_error(), Some(CertificateError::NameMismatch));
    // Expired certificate.
    let (x, k) = ca.issue(
        Kind::P256,
        &format!("DNS:{HOST}"),
        SERVER_AUTH,
        (-7200, -3600),
    );
    let ck = tls_proto::sign::CertifiedKey::new(
        vec![x.der().to_vec()],
        Arc::new(tls_proto::sign::LocalSigningKey::new(k).unwrap()),
    )
    .unwrap();
    let sc = ServerConfig::new(Arc::new(SingleCert(Arc::new(ck))));
    let (_, _, rc, _) = connect(cc.clone(), sc, HOST);
    let e = rc.unwrap_err();
    assert_eq!(e.alert(), Some(AlertDescription::CertificateExpired));
    assert_eq!(e.certificate_error(), Some(CertificateError::Expired));
    // Client usage only.
    let cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "clientAuth");
    let sc = ServerConfig::new(Arc::new(SingleCert(cert)));
    let (_, _, rc, _) = connect(cc, sc, HOST);
    assert_eq!(
        rc.unwrap_err().certificate_error(),
        Some(CertificateError::BadUsage)
    );
}

/// `CertifiedKey::new` refuses a key that is not the certificate's, even of
/// the same family (OpenSSL's `X509_check_private_key`).
#[test]
fn certified_key_requires_the_certificate_key() {
    let ca = Ca::new("Test CA");
    let (x, _) = ca.issue(Kind::P256, &format!("DNS:{HOST}"), SERVER_AUTH, (-60, 3600));
    let (_, other) = ca.issue(Kind::P256, &format!("DNS:{HOST}"), SERVER_AUTH, (-60, 3600));
    let r = tls_proto::sign::CertifiedKey::new(
        vec![x.der().to_vec()],
        Arc::new(tls_proto::sign::LocalSigningKey::new(other).unwrap()),
    );
    assert_eq!(r.unwrap_err(), Error::KeyMismatch);
    // Other family: still the family error.
    let (_, ed) = ca.issue(
        Kind::Ed25519,
        &format!("DNS:{HOST}"),
        SERVER_AUTH,
        (-60, 3600),
    );
    let r = tls_proto::sign::CertifiedKey::new(
        vec![x.der().to_vec()],
        Arc::new(tls_proto::sign::LocalSigningKey::new(ed).unwrap()),
    );
    assert!(matches!(r, Err(Error::InvalidConfig(_))));
}

#[test]
fn client_authentication() {
    let ca = Ca::new("Test CA");
    let (cc, sc) = configs(&ca, Kind::P256);
    let sc = sc.with_client_auth(Arc::new(WebPkiVerifier::new(ca.store())));
    // Without a certificate: required.
    let (_, _, rc, rs) = connect(cc.clone(), sc.clone(), HOST);
    assert_eq!(
        rs.unwrap_err().alert(),
        Some(AlertDescription::CertificateRequired)
    );
    assert!(rc.is_err());
    // With an Ed25519 certificate.
    let id = ca.certified(Kind::Ed25519, "DNS:client.example", "clientAuth");
    let (mut c, mut s, rc, rs) = connect(cc.with_client_auth(id), sc, HOST);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(s.peer_certificates().len(), 1);
    exchange(&mut c, &mut s, 1000);
    // Optional: without a certificate, accepted.
    let (cc, sc) = configs(&ca, Kind::P256);
    let sc = sc.with_client_auth(Arc::new(WebPkiVerifier::new(ca.store()).optional()));
    let (_, s, rc, rs) = connect(cc, sc, HOST);
    rc.unwrap();
    rs.unwrap();
    assert!(s.peer_certificates().is_empty());
}

#[test]
fn key_update_and_close() {
    let ca = Ca::new("Test CA");
    let (cc, sc) = configs(&ca, Kind::Ed25519);
    let (mut c, mut s, rc, rs) = connect(cc, sc, HOST);
    rc.unwrap();
    rs.unwrap();
    c.key_update(true).unwrap();
    exchange(&mut c, &mut s, 64);
    s.key_update(false).unwrap();
    exchange(&mut c, &mut s, 64);
    c.close().unwrap();
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert!(s.peer_has_closed());
    assert_eq!(c.send(b"x"), Err(Error::ConnectionClosed));
}

#[test]
fn tampered_record_is_fatal() {
    let ca = Ca::new("Test CA");
    let (cc, sc) = configs(&ca, Kind::Ed25519);
    let (mut c, mut s, rc, rs) = connect(cc, sc, HOST);
    rc.unwrap();
    rs.unwrap();
    c.send(b"bonjour").unwrap();
    let mut wire = c.take_tls();
    let last = wire.len() - 1;
    wire[last] ^= 1;
    s.read_tls(&wire);
    assert_eq!(
        s.process().unwrap_err().alert(),
        Some(AlertDescription::BadRecordMac)
    );
    // The connection stays failed.
    assert!(s.send(b"x").is_err());
    let alert = s.take_tls();
    c.read_tls(&alert);
    assert_eq!(
        c.process().unwrap_err(),
        Error::AlertReceived(AlertDescription::BadRecordMac)
    );
}

#[test]
fn tls12_only_client_hello_is_refused() {
    // Minimal TLS 1.2 ClientHello (without supported_versions).
    let ca = Ca::new("Test CA");
    let (_, sc) = configs(&ca, Kind::P256);
    let mut s = ServerConnection::new(Arc::new(sc));
    let mut body = vec![3, 3];
    body.extend_from_slice(&[7; 32]);
    body.extend_from_slice(&[0, 0, 2, 0xc0, 0x2f, 1, 0]);
    let mut msg = vec![1, 0, 0, body.len() as u8];
    msg.extend_from_slice(&body);
    let mut rec = vec![22, 3, 1, 0, msg.len() as u8];
    rec.extend_from_slice(&msg);
    s.read_tls(&rec);
    assert_eq!(
        s.process().unwrap_err().alert(),
        Some(AlertDescription::ProtocolVersion)
    );
    assert_eq!(s.take_tls(), [21, 3, 3, 0, 2, 2, 70]);
}

/// ALPN choice by application callback (and refusal), client without SNI.
#[test]
fn alpn_selector_and_client_without_sni() {
    use tls_proto::config::{AlpnChoice, AlpnSelector};
    struct Last;
    impl AlpnSelector for Last {
        fn select(&self, offered: &[&[u8]]) -> AlpnChoice {
            match offered.last() {
                Some(p) if *p != b"reject" => AlpnChoice::Selected(p.to_vec()),
                _ => AlpnChoice::Refuse,
            }
        }
    }
    let ca = Ca::new("Test CA");
    let (cc, sc) = configs(&ca, Kind::P256);
    let sc = sc.with_alpn_selector(Arc::new(Last));
    let cc2 = cc.clone().with_alpn(&[b"reject"]).unwrap();
    let cc = cc.with_alpn(&[b"h2", b"http/1.1"]).unwrap();
    let (c, s, rc, rs) = connect(cc, sc.clone(), HOST);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.alpn_protocol(), Some(&b"http/1.1"[..]));
    assert_eq!(s.alpn_protocol(), Some(&b"http/1.1"[..]));
    let (_, _, _, rs) = connect(cc2, sc.clone(), HOST);
    assert_eq!(
        rs.unwrap_err().alert(),
        Some(AlertDescription::NoApplicationProtocol)
    );

    // Without SNI: the default verifier cannot recognise the
    // server (empty name); a verifier that accepts everything shows that the
    // handshake completes without SNI.
    struct Any;
    impl tls_proto::verify::ServerCertVerifier for Any {
        fn verify_server_cert(
            &self,
            _: &[u8],
            _: &[&[u8]],
            name: &str,
            _: Option<&[u8]>,
        ) -> Result<tls_proto::step::Step<()>, Error> {
            assert_eq!(name, "");
            Ok(tls_proto::step::Step::Ready(()))
        }
    }
    let mut c =
        ClientConnection::without_server_name(Arc::new(ClientConfig::new(Arc::new(Any))), None)
            .unwrap();
    let mut s = ServerConnection::new(Arc::new(sc));
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(s.server_name(), None);
}

#[test]
fn slh_dsa_certificates() {
    use crypto_core::pqc::SlhDsaParams;
    use tls_proto::sigs::SignatureScheme;
    use tls_proto::suites::ProtocolVersion;
    let ca = Ca::new("Test CA");
    // SLH-DSA server: one SHA2 set, one SHAKE set, and the largest
    // (49,856-byte signature, CertificateVerify over 4 records).
    for p in [
        SlhDsaParams::Sha2_128f,
        SlhDsaParams::Shake128f,
        SlhDsaParams::Sha2_256f,
    ] {
        let (cc, sc) = configs(&ca, Kind::SlhDsa(p));
        let (mut c, mut s, rc, rs) = connect(cc, sc, HOST);
        rc.unwrap();
        rs.unwrap();
        assert_eq!(c.peer_certificates().len(), 1, "{p:?}");
        exchange(&mut c, &mut s, 100);
    }
    // SLH-DSA client (client authentication).
    let (cc, sc) = configs(&ca, Kind::P256);
    let sc = sc.with_client_auth(Arc::new(WebPkiVerifier::new(ca.store())));
    let id = ca.certified(
        Kind::SlhDsa(SlhDsaParams::Shake128f),
        "DNS:client.example",
        "clientAuth",
    );
    let (mut c, mut s, rc, rs) = connect(cc.with_client_auth(id), sc, HOST);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(s.peer_certificates().len(), 1);
    exchange(&mut c, &mut s, 100);
    // Client not advertising SLH-DSA: no common scheme.
    let (cc, sc) = configs(&ca, Kind::SlhDsa(SlhDsaParams::Sha2_128f));
    let cc = cc
        .with_signature_schemes(&[SignatureScheme::Ed25519, SignatureScheme::MlDsa65])
        .unwrap();
    let (_, _, _, rs) = connect(cc, sc, HOST);
    assert_eq!(
        rs.unwrap_err().alert(),
        Some(AlertDescription::HandshakeFailure)
    );
    // Hardened TLS 1.2: SLH-DSA excluded (decisions.md §1.18).
    let (cc, sc) = configs(&ca, Kind::SlhDsa(SlhDsaParams::Sha2_128f));
    let cc = cc
        .with_protocol_versions(&[ProtocolVersion::Tls12])
        .unwrap();
    let sc = sc
        .with_protocol_versions(&[ProtocolVersion::Tls12])
        .unwrap();
    let (_, _, rc, rs) = connect(cc, sc, HOST);
    assert!(rc.is_err() && rs.is_err());
}

/// Suite preference order: the server's by default, the
/// client's with `with_client_suite_order` (OpenSSL default).
#[test]
fn suite_preference_order() {
    let ca = Ca::new("Order CA");
    let client_order = [
        CipherSuite::Tls13Aes128GcmSha256,
        CipherSuite::Tls13Aes256GcmSha384,
    ];
    let server_order = [
        CipherSuite::Tls13Aes256GcmSha384,
        CipherSuite::Tls13Aes128GcmSha256,
    ];
    for (client_pref, expected) in [
        (false, CipherSuite::Tls13Aes256GcmSha384),
        (true, CipherSuite::Tls13Aes128GcmSha256),
    ] {
        let (c, s) = configs(&ca, Kind::P256);
        let c = c.with_cipher_suites(&client_order).unwrap();
        let mut s = s.with_cipher_suites(&server_order).unwrap();
        if client_pref {
            s = s.with_client_suite_order();
        }
        let (c, sv, rc, rs) = connect(c, s, HOST);
        rc.unwrap();
        rs.unwrap();
        assert_eq!(c.cipher_suite(), Some(expected));
        // Server signature verified by the client; none on the server side.
        assert_eq!(
            c.peer_signature_scheme(),
            Some(tls_proto::sigs::SignatureScheme::EcdsaP256Sha256)
        );
        assert_eq!(sv.peer_signature_scheme(), None);
        assert_eq!(sv.local_signature_scheme(), c.peer_signature_scheme());
        assert_eq!(c.local_signature_scheme(), None);
    }
}

/// A plaintext alert injected after the TLS 1.3 key change (off-path
/// close attempt) is refused with `unexpected_message`, never taken as a
/// `close_notify` or as the peer's fatal alert.
#[test]
fn plaintext_alert_after_key_change_is_refused() {
    let ca = Ca::new("Test CA");
    for alert in [[1u8, 0], [2, 40]] {
        let (cc, sc) = configs(&ca, Kind::P256);
        let (mut c, _s, rc, rs) = connect(cc, sc, HOST);
        rc.unwrap();
        rs.unwrap();
        let mut rec = vec![21, 3, 3, 0, 2];
        rec.extend_from_slice(&alert);
        c.read_tls(&rec);
        assert_eq!(
            c.process().unwrap_err().alert(),
            Some(AlertDescription::UnexpectedMessage)
        );
        assert!(c.send(b"x").is_err());
    }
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

/// `record_size_limit` (RFC 8449) advertised by the client and by the
/// server, in TLS 1.3 and TLS 1.2: each side fragments to the peer's limit.
#[test]
fn record_size_limit_negotiated() {
    use tls_proto::suites::ProtocolVersion;
    let ca = Ca::new("Test CA");
    assert!(
        configs(&ca, Kind::P256)
            .0
            .with_record_size_limit(63)
            .is_err()
    );
    assert!(
        configs(&ca, Kind::P256)
            .1
            .with_record_size_limit(0x4002)
            .is_err()
    );
    for (versions, overhead) in [
        (&[ProtocolVersion::Tls13][..], 1 + 16),
        (&[ProtocolVersion::Tls12][..], 8 + 16),
    ] {
        let (cc, sc) = configs(&ca, Kind::P256);
        let cc = cc
            .with_protocol_versions(versions)
            .unwrap()
            .with_record_size_limit(256)
            .unwrap();
        let sc = sc
            .with_protocol_versions(versions)
            .unwrap()
            .with_record_size_limit(512)
            .unwrap();
        let (mut c, mut s, rc, rs) = connect(cc, sc, HOST);
        rc.unwrap();
        rs.unwrap();
        // TLS 1.3 counts the inner content type in the limit.
        let tls13 = versions == [ProtocolVersion::Tls13];
        let (to_c, to_s) = if tls13 { (255, 511) } else { (256, 512) };
        s.send(&[1; 3000]).unwrap();
        let wire = s.take_tls();
        assert!(record_lens(&wire).iter().all(|&n| n <= to_c + overhead));
        assert!(record_lens(&wire).len() >= 3000 / to_c);
        c.read_tls(&wire);
        c.process().unwrap();
        let mut buf = vec![0u8; 4000];
        assert_eq!(c.recv(&mut buf), 3000);
        c.send(&[2; 3000]).unwrap();
        let wire = c.take_tls();
        assert!(record_lens(&wire).iter().all(|&n| n <= to_s + overhead));
        s.read_tls(&wire);
        s.process().unwrap();
        assert_eq!(s.recv(&mut buf), 3000);
    }
}

/// mTLS with `certificate_authorities` (TLS 1.3 extension, TLS 1.2 field):
/// the client holding two certificates presents the one issued by the
/// authority the server names; without names, the first one.
#[test]
fn client_certificate_chosen_by_authorities() {
    use tls_proto::suites::ProtocolVersion;
    let ca = Ca::new("Test CA");
    let other = Ca::new("Client CA");
    let names = [other.cert.cert().unwrap().subject.raw.to_vec()];
    let from_ca = ca.certified(Kind::P256, "DNS:a.example", "clientAuth");
    let from_other = other.certified(Kind::P256, "DNS:b.example", "clientAuth");
    assert!(
        configs(&ca, Kind::P256)
            .1
            .with_client_ca_names(&[&[0x30, 0x03, 1, 2, 3]])
            .is_err()
    );
    for versions in [&[ProtocolVersion::Tls13][..], &[ProtocolVersion::Tls12]] {
        let (cc, sc) = configs(&ca, Kind::P256);
        let cc = cc
            .with_protocol_versions(versions)
            .unwrap()
            .with_client_certs(vec![Arc::clone(&from_ca), Arc::clone(&from_other)]);
        let sc = sc
            .with_protocol_versions(versions)
            .unwrap()
            .with_client_auth(Arc::new(WebPkiVerifier::new(other.store())));
        // Without names: the first certificate, refused by the server.
        let (c, _, _, rs) = connect(cc.clone(), sc.clone(), HOST);
        assert!(rs.is_err(), "{versions:?}");
        assert!(c.peer_ca_names().is_empty());
        let sc = sc.with_client_ca_names(&[names[0].as_slice()]).unwrap();
        let (mut c, mut s, rc, rs) = connect(cc, sc, HOST);
        rc.unwrap();
        rs.unwrap();
        assert_eq!(s.peer_certificates(), from_other.chain());
        // The client exposes the names received; the server has none.
        assert_eq!(c.peer_ca_names(), &names[..]);
        assert!(s.peer_ca_names().is_empty());
        exchange(&mut c, &mut s, 100);
    }
}

/// Client certificate chosen on receipt of the `CertificateRequest`
/// (`ResolvesClientCert`): the resolver sees the authorities and schemes
/// requested, and is not consulted when the configuration has a
/// certificate.
#[test]
fn client_certificate_from_resolver() {
    use std::sync::Mutex;
    use tls_proto::sign::{CertifiedKey, ResolvesClientCert};
    use tls_proto::sigs::SignatureScheme;
    use tls_proto::suites::ProtocolVersion;
    /// Authorities and schemes seen by one call.
    type Seen = (Vec<Vec<u8>>, Vec<SignatureScheme>);
    struct Resolver {
        cert: Arc<CertifiedKey>,
        seen: Mutex<Vec<Seen>>,
    }
    impl ResolvesClientCert for Resolver {
        fn resolve(
            &self,
            authorities: &[&[u8]],
            schemes: &[SignatureScheme],
        ) -> Option<Arc<CertifiedKey>> {
            self.seen.lock().unwrap().push((
                authorities.iter().map(|a| a.to_vec()).collect(),
                schemes.to_vec(),
            ));
            Some(Arc::clone(&self.cert))
        }
    }
    let ca = Ca::new("Test CA");
    let names = [ca.cert.cert().unwrap().subject.raw.to_vec()];
    let cert = ca.certified(Kind::P256, "DNS:a.example", "clientAuth");
    for versions in [&[ProtocolVersion::Tls13][..], &[ProtocolVersion::Tls12]] {
        let resolver = Arc::new(Resolver {
            cert: Arc::clone(&cert),
            seen: Mutex::new(Vec::new()),
        });
        let (cc, sc) = configs(&ca, Kind::P256);
        let cc = cc
            .with_protocol_versions(versions)
            .unwrap()
            .with_client_cert_resolver(Arc::clone(&resolver) as Arc<dyn ResolvesClientCert>);
        let sc = sc
            .with_protocol_versions(versions)
            .unwrap()
            .with_client_auth(Arc::new(WebPkiVerifier::new(ca.store())))
            .with_client_ca_names(&[names[0].as_slice()])
            .unwrap()
            .with_client_signature_schemes(&[SignatureScheme::EcdsaP256Sha256])
            .unwrap();
        // No certificate requested: the resolver is not called.
        let (cc0, sc0) = configs(&ca, Kind::P256);
        let cc0 = cc0
            .with_protocol_versions(versions)
            .unwrap()
            .with_client_cert_resolver(Arc::clone(&resolver) as Arc<dyn ResolvesClientCert>);
        let sc0 = sc0.with_protocol_versions(versions).unwrap();
        let (_, _, rc, rs) = connect(cc0, sc0, HOST);
        rc.unwrap();
        rs.unwrap();
        assert!(resolver.seen.lock().unwrap().is_empty());
        // Requested: called once with the names and the schemes.
        let (mut c, mut s, rc, rs) = connect(cc.clone(), sc.clone(), HOST);
        rc.unwrap();
        rs.unwrap();
        assert_eq!(s.peer_certificates(), cert.chain());
        exchange(&mut c, &mut s, 10);
        let seen = resolver.seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 1, "{versions:?}");
        assert_eq!(seen[0].0, names.to_vec());
        assert_eq!(seen[0].1, vec![SignatureScheme::EcdsaP256Sha256]);
        // A configured certificate takes precedence over the resolver.
        let other = ca.certified(Kind::P256, "DNS:b.example", "clientAuth");
        let (_, s, rc, rs) = connect(cc.with_client_auth(Arc::clone(&other)), sc.clone(), HOST);
        rc.unwrap();
        rs.unwrap();
        assert_eq!(s.peer_certificates(), other.chain());
        assert_eq!(resolver.seen.lock().unwrap().len(), 1);
        // Schemes the client key cannot produce: no certificate sent, and
        // the server that requires one refuses.
        let (cc, _) = configs(&ca, Kind::P256);
        let cc = cc
            .with_protocol_versions(versions)
            .unwrap()
            .with_client_auth(Arc::clone(&cert));
        let sc = sc
            .with_client_signature_schemes(&[SignatureScheme::EcdsaP384Sha384])
            .unwrap();
        let (_, _, _, rs) = connect(cc, sc, HOST);
        assert!(rs.is_err(), "{versions:?}");
    }
}

/// `state()` through the life of a connection, and secrets wiped once
/// both directions are closed (exporter unavailable, nothing more sent).
#[test]
fn connection_state_and_wipe_on_close() {
    use tls_proto::ConnectionState;
    let ca = Ca::new("Test CA");
    let (cc, sc) = configs(&ca, Kind::P256);
    let mut c = ClientConnection::new(Arc::new(cc), HOST).unwrap();
    let mut s = ServerConnection::new(Arc::new(sc));
    assert_eq!(c.state(), ConnectionState::HandshakeInProgress);
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.state(), ConnectionState::Connected);
    assert_eq!(s.state(), ConnectionState::Connected);
    let mut out = [0u8; 32];
    c.export_keying_material(b"EXPORTER-test", None, &mut out)
        .unwrap();
    // Half-closed: the client still reads, can no longer write.
    c.close().unwrap();
    assert_eq!(c.state(), ConnectionState::Closed);
    assert!(c.send(b"x").is_err());
    assert!(c.key_update(false).is_err());
    let wire = c.take_tls();
    s.read_tls(&wire);
    s.process().unwrap();
    assert!(s.peer_has_closed());
    s.send(b"last words").unwrap();
    s.close().unwrap();
    c.read_tls(&s.take_tls());
    c.process().unwrap();
    let mut buf = [0u8; 16];
    assert_eq!(c.recv(&mut buf), 10);
    // Both directions closed: secrets wiped.
    assert!(
        c.export_keying_material(b"EXPORTER-test", None, &mut out)
            .is_err()
    );
    assert!(
        s.export_keying_material(b"EXPORTER-test", None, &mut out)
            .is_err()
    );
    assert!(c.take_tls().is_empty());
    // Failure: Error state.
    let (cc, sc) = configs(&ca, Kind::P256);
    let (mut c, _s, _, _) = connect(cc, sc, HOST);
    c.read_tls(&[
        23, 3, 3, 0, 17, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ]);
    assert!(c.process().is_err());
    assert!(matches!(c.state(), ConnectionState::Error(_)));
}
