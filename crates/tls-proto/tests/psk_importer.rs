//! External PSK importer (RFC 9258, decisions.md §1.35), in memory:
//! imported PSKs accepted without a certificate (the client's verifier
//! would refuse the server's) with SHA-256 and SHA-384 target KDFs, over
//! TLS 1.3 and DTLS 1.3 (`target_protocol` 0xfefc), `HelloRetryRequest`,
//! mismatching context (not selected: certificate fallback), imported and
//! non-imported PSKs never confused (`imp binder` / `ext binder`), and
//! coexistence of both kinds in one server store.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

mod common;

use common::{Ca, Kind, pump};
use crypto_core::digest::DigestAlgorithm;
use std::sync::Arc;
use std::time::Instant;
use tls_proto::client::ClientConnection;
use tls_proto::config::{ClientConfig, ServerConfig};
use tls_proto::dtls::{DtlsConfig, DtlsConnection};
use tls_proto::kx::NamedGroup;
use tls_proto::psk::{
    ExternalPsk, ImportedIdentity, ImportedPskStore, ImporterPsk, PskStore, TargetKdf,
    TargetProtocol,
};
use tls_proto::server::ServerConnection;
use tls_proto::sign::SingleCert;
use tls_proto::suites::CipherSuite;
use tls_proto::verify::WebPkiVerifier;

const HOST: &str = "objet.example";
const EPSK: &[u8] = b"0123456789abcdef0123456789abcdef";

fn importer(context: &[u8]) -> ImporterPsk {
    ImporterPsk::new(b"sensor-7", EPSK, DigestAlgorithm::Sha256)
        .unwrap()
        .with_context(context)
        .unwrap()
}

/// Server certificate from `server_ca`; client trusting `client_ca`.
fn configs(server_ca: &Ca, client_ca: &Ca) -> (ClientConfig, ServerConfig) {
    let cert = server_ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let client = ClientConfig::new(Arc::new(WebPkiVerifier::new(client_ca.store())));
    let server = ServerConfig::new(Arc::new(SingleCert(cert)));
    (client, server)
}

/// Configurations where only a PSK can authenticate the server.
fn untrusted() -> (ClientConfig, ServerConfig) {
    configs(&Ca::new("Server CA"), &Ca::new("Other CA"))
}

fn store(s: ImportedPskStore) -> Arc<dyn PskStore> {
    Arc::new(s)
}

fn connect(
    cc: ClientConfig,
    sc: ServerConfig,
) -> (
    ClientConnection,
    ServerConnection,
    Result<(), tls_proto::Error>,
    Result<(), tls_proto::Error>,
) {
    let mut c = ClientConnection::new(Arc::new(cc), HOST).unwrap();
    let mut s = ServerConnection::new(Arc::new(sc));
    let (rc, rs) = pump(&mut c, &mut s);
    (c, s, rc, rs)
}

fn exchange(c: &mut ClientConnection, s: &mut ServerConnection) {
    c.send(b"ping").unwrap();
    let (rc, rs) = pump(c, s);
    rc.unwrap();
    rs.unwrap();
    let mut b = [0u8; 8];
    assert_eq!(s.recv(&mut b), 4);
    assert_eq!(&b[..4], b"ping");
}

fn wire_identity(context: &[u8], kdf: TargetKdf) -> Vec<u8> {
    importer(context)
        .identity(TargetProtocol::Tls13, kdf)
        .encode()
        .unwrap()
}

#[test]
fn imported_sha256_accepted_without_certificate() {
    let (cc, sc) = untrusted();
    let cc = cc.with_imported_psk(importer(b"app-v1"));
    let sc = sc.with_external_psks(store(
        ImportedPskStore::new().with_importer(importer(b"app-v1")),
    ));
    let (mut c, mut s, rc, rs) = connect(cc, sc);
    rc.unwrap();
    rs.unwrap();
    let id = wire_identity(b"app-v1", TargetKdf::HkdfSha256);
    assert_eq!(c.external_psk_identity(), Some(id.as_slice()));
    assert_eq!(s.external_psk_identity(), Some(id.as_slice()));
    // Both KDFs offered: the server takes the first known (SHA-256).
    assert_eq!(c.cipher_suite().unwrap().hash(), DigestAlgorithm::Sha256);
    assert!(c.peer_certificates().is_empty());
    exchange(&mut c, &mut s);
}

#[test]
fn imported_sha384() {
    // Target KDF restricted to SHA-384 on both sides.
    let (cc, sc) = untrusted();
    let imp = || {
        importer(b"")
            .with_target_kdfs(&[TargetKdf::HkdfSha384])
            .unwrap()
    };
    let cc = cc.with_imported_psk(imp());
    let sc = sc.with_external_psks(store(ImportedPskStore::new().with_importer(imp())));
    let (mut c, mut s, rc, rs) = connect(cc, sc);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.cipher_suite(), Some(CipherSuite::Tls13Aes256GcmSha384));
    let id = wire_identity(b"", TargetKdf::HkdfSha384);
    assert_eq!(s.external_psk_identity(), Some(id.as_slice()));
    exchange(&mut c, &mut s);

    // Both KDFs targeted, only SHA-384 suites offered by the client: only
    // the SHA-384 imported PSK is offered and selected.
    let (cc, sc) = untrusted();
    let cc = cc
        .with_cipher_suites(&[CipherSuite::Tls13Aes256GcmSha384])
        .unwrap()
        .with_imported_psk(importer(b""));
    let sc = sc.with_external_psks(store(ImportedPskStore::new().with_importer(importer(b""))));
    let (c, _s, rc, rs) = connect(cc, sc);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.external_psk_identity(), Some(id.as_slice()));
}

#[test]
fn hello_retry_keeps_imported_psk() {
    let (cc, sc) = untrusted();
    let cc = cc
        .with_groups(
            &[NamedGroup::X25519, NamedGroup::Secp384r1],
            &[NamedGroup::X25519],
        )
        .unwrap()
        .with_imported_psk(importer(b"ctx"));
    let sc = sc
        .with_groups(&[NamedGroup::Secp384r1])
        .unwrap()
        .with_external_psks(store(
            ImportedPskStore::new().with_importer(importer(b"ctx")),
        ));
    let (mut c, mut s, rc, rs) = connect(cc, sc);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.key_exchange_group(), Some(NamedGroup::Secp384r1));
    assert!(c.external_psk_identity().is_some());
    exchange(&mut c, &mut s);
}

#[test]
fn mismatching_context_is_refused() {
    // Not selected: the server's certificate is then verified, and refused
    // by a client that does not trust it.
    let (cc, sc) = untrusted();
    let cc = cc.with_imported_psk(importer(b"tenant-a"));
    let sc = sc.with_external_psks(store(
        ImportedPskStore::new().with_importer(importer(b"tenant-b")),
    ));
    let (c, _s, rc, _rs) = connect(cc, sc);
    assert!(rc.is_err());
    assert_eq!(c.external_psk_identity(), None);

    // With a trusted certificate: plain certificate handshake.
    let ca = Ca::new("CA");
    let (cc, sc) = configs(&ca, &ca);
    let cc = cc.with_imported_psk(importer(b"tenant-a"));
    let sc = sc.with_external_psks(store(
        ImportedPskStore::new().with_importer(importer(b"tenant-b")),
    ));
    let (c, _s, rc, rs) = connect(cc, sc);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.external_psk_identity(), None);
    assert!(!c.peer_certificates().is_empty());
}

#[test]
fn imported_and_plain_never_confused() {
    // Client imports, server knows the EPSK as is under the encoded
    // ImportedIdentity: the binder label differs (imp / ext), refused.
    let (cc, sc) = untrusted();
    let cc = cc.with_imported_psk(importer(b""));
    let id = wire_identity(b"", TargetKdf::HkdfSha256);
    let as_is = ExternalPsk::new(&id, EPSK, DigestAlgorithm::Sha256).unwrap();
    let sc = sc.with_external_psks(Arc::new(vec![as_is]));
    let (_c, _s, rc, rs) = connect(cc, sc);
    assert!(rc.is_err() || rs.is_err());

    // Client uses the EPSK as is, server only imports it: not selected.
    let (cc, sc) = untrusted();
    let cc =
        cc.with_external_psk(ExternalPsk::new(b"sensor-7", EPSK, DigestAlgorithm::Sha256).unwrap());
    let sc = sc.with_external_psks(store(ImportedPskStore::new().with_importer(importer(b""))));
    let (c, _s, rc, _rs) = connect(cc, sc);
    assert!(rc.is_err());
    assert_eq!(c.external_psk_identity(), None);
}

#[test]
fn coexistence_with_non_imported_psks() {
    let server_store = || {
        store(
            ImportedPskStore::new()
                .with_importer(importer(b"app"))
                .with_external(
                    ExternalPsk::new(b"legacy-1", b"fedcba9876543210", DigestAlgorithm::Sha256)
                        .unwrap(),
                ),
        )
    };
    // Plain PSK client.
    let (cc, sc) = untrusted();
    let cc = cc.with_external_psk(
        ExternalPsk::new(b"legacy-1", b"fedcba9876543210", DigestAlgorithm::Sha256).unwrap(),
    );
    let (mut c, mut s, rc, rs) = connect(cc, sc.with_external_psks(server_store()));
    rc.unwrap();
    rs.unwrap();
    assert_eq!(s.external_psk_identity(), Some(&b"legacy-1"[..]));
    exchange(&mut c, &mut s);
    // Importing client.
    let (cc, sc) = untrusted();
    let (mut c, mut s, rc, rs) = connect(
        cc.with_imported_psk(importer(b"app")),
        sc.with_external_psks(server_store()),
    );
    rc.unwrap();
    rs.unwrap();
    let id = wire_identity(b"app", TargetKdf::HkdfSha256);
    assert_eq!(s.external_psk_identity(), Some(id.as_slice()));
    exchange(&mut c, &mut s);
    // Client offering both, the plain one unknown to the server: the
    // imported one (second identity) is selected.
    let (cc, sc) = untrusted();
    let cc = cc
        .with_external_psk(
            ExternalPsk::new(b"unknown", b"fedcba9876543210", DigestAlgorithm::Sha256).unwrap(),
        )
        .with_imported_psk(importer(b"app"));
    let (mut c, mut s, rc, rs) = connect(cc, sc.with_external_psks(server_store()));
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.external_psk_identity(), Some(id.as_slice()));
    exchange(&mut c, &mut s);
}

#[test]
fn identity_on_the_wire() {
    let id = ImportedIdentity::decode(&wire_identity(b"app", TargetKdf::HkdfSha384)).unwrap();
    assert_eq!(id.external_identity, b"sensor-7");
    assert_eq!(id.context, b"app");
    assert_eq!(id.target_protocol, 0x0304);
    assert_eq!(id.target_kdf, 0x0002);
}

/// DTLS 1.3 handshake between `cc` and `sc`; `true` if both ends are
/// established.
fn dtls_connect(cc: ClientConfig, sc: ServerConfig) -> bool {
    let mut now = Instant::now();
    let mut c =
        DtlsConnection::client(Arc::new(cc), HOST, DtlsConfig::default(), None, now).unwrap();
    let mut s = DtlsConnection::server(Arc::new(sc), DtlsConfig::default(), now).unwrap();
    let mut buf = Vec::new();
    let pump = |c: &mut DtlsConnection, s: &mut DtlsConnection, now, buf: &mut Vec<u8>| {
        for _ in 0..50 {
            let mut moved = false;
            while c.poll_transmit(now, buf).is_some() {
                moved = true;
                s.recv(now, &buf.clone());
            }
            while s.poll_transmit(now, buf).is_some() {
                moved = true;
                c.recv(now, &buf.clone());
            }
            if !moved {
                break;
            }
        }
    };
    for _ in 0..20 {
        pump(&mut c, &mut s, now, &mut buf);
        if c.is_established() && s.is_established() {
            break;
        }
        // Timers (retransmissions, delayed acknowledgements).
        let Some(t) = [c.timeout(), s.timeout()].into_iter().flatten().min() else {
            break;
        };
        now = now.max(t);
        c.handle_timeout(now);
        s.handle_timeout(now);
    }
    if !(c.is_established() && s.is_established()) {
        return false;
    }
    c.send(b"coap").unwrap();
    pump(&mut c, &mut s, now, &mut buf);
    s.recv_datagram().as_deref() == Some(&b"coap"[..])
}

#[test]
fn dtls13_imported_psk() {
    // target_protocol 0xfefc and "dtls13" labels, PSK alone authenticates.
    let (cc, sc) = untrusted();
    let cc = cc.with_imported_psk(importer(b"coap"));
    let sc = sc.with_external_psks(store(
        ImportedPskStore::new().with_importer(importer(b"coap")),
    ));
    assert!(dtls_connect(cc, sc));
    // Other context: not selected, the untrusted certificate is refused.
    let (cc, sc) = untrusted();
    let cc = cc.with_imported_psk(importer(b"coap"));
    let sc = sc.with_external_psks(store(
        ImportedPskStore::new().with_importer(importer(b"http")),
    ));
    assert!(!dtls_connect(cc, sc));
    // A TLS 1.3 identity is not accepted on DTLS 1.3 (wrong
    // target_protocol): a server that only knows the TLS 1.3 imported PSK
    // as an imported identity for TLS does not select it.
    let tls_only = importer(b"coap")
        .import(TargetProtocol::Tls13, TargetKdf::HkdfSha256)
        .unwrap();
    let st = ImportedPskStore::new().with_importer(importer(b"coap"));
    assert!(st.find_for(tls_only.identity(), true).is_none());
    assert!(st.find_for(tls_only.identity(), false).is_some());
}
