//! TLS extensions with their own API through the façade (decisions.md
//! §1.35, wave D), in memory: Exported Authenticators (RFC 9261) in both
//! directions, external PSK importer (RFC 9258) in TLS 1.3 and DTLS 1.3,
//! Delegated Credentials (RFC 9345) for servers and clients, DTLS
//! connection IDs (RFC 9146 / RFC 9147 §9), experimental composite ML-DSA
//! signature schemes; each with its refusals.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    missing_docs
)]

mod common;

use common::{Ca, HOST, p256, pump};
use crypto_core::pqc::CompositeMlDsaParams;
use formats_store::key::{KeySpec, PrivateKey};
use opentls::{
    CertificateError, ClientAuth, ClientConfig, ClientConnection, ConnectionIdUsage,
    DelegatedCredential, DelegationRole, DtlsClientConnection, DtlsServerConnection, ErrorKind,
    ExportedAuthenticator, ExportedAuthenticatorRequest, Identity, ImportedPsk, KeyPair,
    PeerIdentity, PskHash, Purpose, SecurityProfile, ServerConfig, ServerConnection,
};
use std::time::{Duration, Instant};

/// `DelegationUsage` extension (RFC 9345 §4.2), value `NULL`.
const DELEGATION_USAGE: (&str, &str) = ("1.3.6.1.4.1.44363.44", "DER:0500");

fn client_config(ca: &Ca) -> ClientConfig {
    ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .build()
        .unwrap()
}

/// Handshake in memory; returns both connections and their results.
fn connect(
    cc: &ClientConfig,
    sc: &ServerConfig,
) -> (
    ClientConnection,
    ServerConnection,
    Result<(), String>,
    Result<(), String>,
) {
    let mut c = ClientConnection::new(cc, HOST).unwrap();
    let mut s = ServerConnection::new(sc);
    let (rc, rs) = pump(&mut c, &mut s);
    (c, s, rc, rs)
}

fn established(cc: &ClientConfig, sc: &ServerConfig) -> (ClientConnection, ServerConnection) {
    let (c, s, rc, rs) = connect(cc, sc);
    rc.unwrap();
    rs.unwrap();
    assert!(!c.is_handshaking() && !s.is_handshaking());
    (c, s)
}

fn identity(pem: &common::Pem) -> Identity {
    Identity::from_pem(pem.chain.as_bytes(), pem.key.as_bytes()).unwrap()
}

// ----- Exported Authenticators (RFC 9261) -----

#[test]
fn exported_authenticator_server_to_client() {
    let ca = Ca::new("EA CA");
    let sc = ServerConfig::builder(ca.server()).build().unwrap();
    let (mut c, mut s) = established(&client_config(&ca), &sc);
    let other = identity(&ca.issue("DNS:other.example", "serverAuth"));

    let request = c
        .exported_authenticator_request(Some("other.example"))
        .unwrap();
    let parsed = ExportedAuthenticatorRequest::parse(&request).unwrap();
    assert!(parsed.is_from_client());
    assert_eq!(parsed.server_name(), Some("other.example"));
    assert_eq!(parsed.context().len(), 32);

    let auth = s
        .exported_authenticator(Some(&request), Some(&other))
        .unwrap();
    assert_eq!(
        ExportedAuthenticator::context_of(&auth).unwrap().as_deref(),
        Some(parsed.context())
    );
    let v = c
        .validate_exported_authenticator(Some(&request), &auth)
        .unwrap();
    let ExportedAuthenticator::Certificate { context, chain } = &v else {
        panic!("{v:?}");
    };
    assert_eq!(context.as_slice(), parsed.context());
    assert_eq!(chain.certificates().len(), 1);
    // The chain is verified by the application, for the name it expected.
    v.verify(&ca.anchors(), &Purpose::server("other.example"), None)
        .unwrap();
    let e = v
        .verify(&ca.anchors(), &Purpose::server(HOST), None)
        .unwrap_err();
    assert_eq!(
        e.kind(),
        ErrorKind::Certificate(CertificateError::NameMismatch)
    );
    // A request is answered once: the same authenticator again is refused.
    assert!(
        c.validate_exported_authenticator(Some(&request), &auth)
            .is_err()
    );

    // Spontaneous server authenticator.
    let spontaneous = s.exported_authenticator(None, Some(&other)).unwrap();
    assert!(matches!(
        c.validate_exported_authenticator(None, &spontaneous)
            .unwrap(),
        ExportedAuthenticator::Certificate { .. }
    ));
    // A spontaneous authenticator needs an identity.
    assert_eq!(
        s.exported_authenticator(None, None).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
}

#[test]
fn exported_authenticator_client_to_server_and_refusals() {
    let ca = Ca::new("EA CA");
    let sc = ServerConfig::builder(ca.server()).build().unwrap();
    let (mut c, mut s) = established(&client_config(&ca), &sc);
    let client_id = ca.client();

    let request = s
        .exported_authenticator_request(Some(&ca.anchors()))
        .unwrap();
    assert!(
        !ExportedAuthenticatorRequest::parse(&request)
            .unwrap()
            .is_from_client()
    );
    let auth = c
        .exported_authenticator(&request, Some(&client_id))
        .unwrap();

    // Tampered authenticator: refused, the connection is unaffected.
    let mut bad = auth.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert_eq!(
        s.validate_exported_authenticator(&request, &bad)
            .unwrap_err()
            .kind(),
        ErrorKind::Protocol
    );
    let v = s.validate_exported_authenticator(&request, &auth).unwrap();
    let path = v.verify(&ca.anchors(), &Purpose::Client, None).unwrap();
    assert_eq!(path.certificates().len(), 2);

    // Declined request.
    let request = s.exported_authenticator_request(None).unwrap();
    let empty = c.exported_authenticator(&request, None).unwrap();
    assert_eq!(ExportedAuthenticator::context_of(&empty).unwrap(), None);
    let v = s.validate_exported_authenticator(&request, &empty).unwrap();
    assert!(matches!(v, ExportedAuthenticator::Declined { .. }));
    assert_eq!(
        v.verify(&ca.anchors(), &Purpose::Client, None)
            .unwrap_err()
            .kind(),
        ErrorKind::Certificate(CertificateError::Required)
    );

    // A request of the wrong direction, and data still flows.
    let own = c.exported_authenticator_request(None).unwrap();
    assert!(c.exported_authenticator(&own, Some(&client_id)).is_err());
    c.send(b"still up").unwrap();
    let s_end: &mut dyn common::Endpoint = &mut s;
    s_end.feed(&c.take_tls()).unwrap();
    let mut buf = [0u8; 16];
    let n = s.recv(&mut buf);
    assert_eq!(&buf[..n], b"still up");
}

#[test]
fn exported_authenticators_need_an_established_connection() {
    let ca = Ca::new("EA CA");
    let mut c = ClientConnection::new(&client_config(&ca), HOST).unwrap();
    assert_eq!(
        c.exported_authenticator_request(None).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
}

// ----- External PSK importer (RFC 9258) -----

fn psk(context: &[u8]) -> ImportedPsk {
    ImportedPsk::new(b"device-17", &[0x42; 32], PskHash::Sha256)
        .unwrap()
        .with_context(context)
        .unwrap()
}

#[test]
fn imported_psk_authenticates_both_sides() {
    let ca = Ca::new("PSK CA");
    let cc = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .imported_psk(psk(b"v1"))
        .build()
        .unwrap();
    let sc = ServerConfig::builder(ca.server())
        .imported_psks([psk(b"v1")])
        .build()
        .unwrap();
    let (c, s) = established(&cc, &sc);
    assert_eq!(
        c.external_psk_identity().as_deref(),
        Some(&b"device-17"[..])
    );
    assert_eq!(
        s.external_psk_identity().as_deref(),
        Some(&b"device-17"[..])
    );
    // No certificate: the PSK authenticated the server.
    assert_eq!(c.info().peer_identity(), &PeerIdentity::None);

    // SHA-384 key under the sovereign profile (AES-256 suites only).
    let k384 = ImportedPsk::new(b"device-18", &[7; 48], PskHash::Sha384).unwrap();
    let cc = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .security_profile(SecurityProfile::SovereignPqc)
        .imported_psk(k384.clone())
        .build()
        .unwrap();
    let sc = ServerConfig::builder(ca.server())
        .imported_psks([psk(b"v1"), k384])
        .build()
        .unwrap();
    let (c, _) = established(&cc, &sc);
    assert_eq!(
        c.external_psk_identity().as_deref(),
        Some(&b"device-18"[..])
    );
}

#[test]
fn imported_psk_with_another_context_falls_back_to_certificates() {
    let ca = Ca::new("PSK CA");
    let cc = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .imported_psk(psk(b"v1"))
        .build()
        .unwrap();
    let sc = ServerConfig::builder(ca.server())
        .imported_psks([psk(b"v2")])
        .build()
        .unwrap();
    let (c, s) = established(&cc, &sc);
    assert_eq!(c.external_psk_identity(), None);
    assert_eq!(s.external_psk_identity(), None);
    assert!(c.info().peer_identity().end_entity().is_some());

    // Another key under the same identity: refused (wrong binder).
    let other = ImportedPsk::new(b"device-17", &[0x43; 32], PskHash::Sha256).unwrap();
    let cc = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .imported_psk(other)
        .build()
        .unwrap();
    let sc = ServerConfig::builder(ca.server())
        .imported_psks([psk(b"")])
        .build()
        .unwrap();
    let (_, _, rc, rs) = connect(&cc, &sc);
    assert!(rc.is_err() && rs.is_err());
}

// ----- Delegated Credentials (RFC 9345) -----

/// Identity whose certificate allows delegation (`eku`), and that
/// certificate.
fn delegating(ca: &Ca, san: &str, eku: &str) -> Identity {
    identity(&ca.issue_with_extensions(san, eku, p256(), &[DELEGATION_USAGE]))
}

#[test]
fn server_delegated_credential() {
    let ca = Ca::new("DC CA");
    let base = delegating(&ca, &format!("DNS:{HOST}"), "serverAuth");
    let dc_key = KeyPair::generate(SecurityProfile::Standard).unwrap();
    let dc = DelegatedCredential::issue(
        &base,
        &dc_key.public_key(),
        DelegationRole::Server,
        Duration::from_secs(3600),
    )
    .unwrap();
    assert_eq!(
        DelegatedCredential::from_bytes(&dc.to_bytes().unwrap()).unwrap(),
        dc
    );
    assert_eq!(dc.public_key().unwrap(), dc_key.public_key());
    let leaf = &base.certificates()[0];
    assert!(dc.expires_at(leaf) > std::time::SystemTime::now());
    let served = base.with_delegated_credential(&dc, &dc_key).unwrap();
    let sc = ServerConfig::builder(served).build().unwrap();

    let cc = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .accept_delegated_credentials()
        .build()
        .unwrap();
    let (c, s) = established(&cc, &sc);
    assert_eq!(c.peer_delegated_credential(), Some(dc));
    assert!(s.used_delegated_credential());
    assert!(!c.used_delegated_credential());

    // A client that does not accept credentials gets the certificate key.
    let (c, s) = established(&client_config(&ca), &sc);
    assert_eq!(c.peer_delegated_credential(), None);
    assert!(!s.used_delegated_credential());
}

#[test]
fn client_delegated_credential() {
    let ca = Ca::new("DC CA");
    let base = delegating(&ca, "DNS:client.example", "clientAuth");
    let dc_key = KeyPair::generate(SecurityProfile::Standard).unwrap();
    let dc = DelegatedCredential::issue(
        &base,
        &dc_key.public_key(),
        DelegationRole::Client,
        Duration::from_secs(600),
    )
    .unwrap();
    let client_id = base.with_delegated_credential(&dc, &dc_key).unwrap();
    let cc = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .client_identity(client_id)
        .build()
        .unwrap();
    let sc = ServerConfig::builder(ca.server())
        .client_auth(ClientAuth::Required(ca.anchors()))
        .accept_client_delegated_credentials()
        .build()
        .unwrap();
    let (c, s) = established(&cc, &sc);
    assert!(c.used_delegated_credential());
    assert_eq!(s.peer_delegated_credential(), Some(dc));
}

#[test]
fn delegated_credential_refusals() {
    let ca = Ca::new("DC CA");
    let dc_key = KeyPair::generate(SecurityProfile::Standard).unwrap();
    // Certificate without DelegationUsage.
    let plain = ca.server();
    let e = DelegatedCredential::issue(
        &plain,
        &dc_key.public_key(),
        DelegationRole::Server,
        Duration::from_secs(60),
    )
    .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput);
    // Longer than 7 days.
    let base = delegating(&ca, &format!("DNS:{HOST}"), "serverAuth");
    let e = DelegatedCredential::issue(
        &base,
        &dc_key.public_key(),
        DelegationRole::Server,
        Duration::from_secs(8 * 86_400),
    )
    .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput);
    // Another key than the credential's.
    let dc = DelegatedCredential::issue(
        &base,
        &dc_key.public_key(),
        DelegationRole::Server,
        Duration::from_secs(60),
    )
    .unwrap();
    let other = KeyPair::generate(SecurityProfile::Standard).unwrap();
    assert_eq!(
        base.with_delegated_credential(&dc, &other)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
    // A credential issued under another certificate.
    let base2 = delegating(&ca, &format!("DNS:{HOST}"), "serverAuth");
    assert!(base2.with_delegated_credential(&dc, &dc_key).is_err());
}

// ----- Composite ML-DSA (experimental) -----

fn composite_identity(ca: &Ca, san: &str, eku: &str) -> Identity {
    let key = PrivateKey::generate(KeySpec::CompositeMlDsa(
        CompositeMlDsaParams::MlDsa65EcdsaP256,
    ))
    .unwrap();
    identity(&ca.issue_with_key(san, eku, key))
}

#[test]
fn composite_server_signature_is_opt_in() {
    let ca = Ca::new("Composite CA");
    let sc = ServerConfig::builder(composite_identity(
        &ca,
        &format!("DNS:{HOST}"),
        "serverAuth",
    ))
    .build()
    .unwrap();
    let cc = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .enable_experimental_composite_signatures()
        .build()
        .unwrap();
    let (c, _) = established(&cc, &sc);
    assert!(c.info().peer_signature_is_post_quantum());

    // Without the opt-in the client offers no composite scheme.
    let (_, _, rc, rs) = connect(&client_config(&ca), &sc);
    assert!(rc.is_err() && rs.is_err());
}

#[test]
fn composite_client_signature_is_opt_in() {
    let ca = Ca::new("Composite CA");
    let client_id = composite_identity(&ca, "DNS:client.example", "clientAuth");
    let cc = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .client_identity(client_id)
        .build()
        .unwrap();
    let sc = ServerConfig::builder(ca.server())
        .client_auth(ClientAuth::Required(ca.anchors()))
        .enable_experimental_composite_signatures()
        .build()
        .unwrap();
    let (_, s) = established(&cc, &sc);
    assert!(s.info().peer_signature_is_post_quantum());
    assert!(s.info().peer_identity().end_entity().is_some());

    // A server that does not request composites: the client has no usable
    // scheme and authentication fails.
    let sc = ServerConfig::builder(ca.server())
        .client_auth(ClientAuth::Required(ca.anchors()))
        .build()
        .unwrap();
    let (_, _, rc, rs) = connect(&cc, &sc);
    assert!(rc.is_err() || rs.is_err());
}

// ----- DTLS connection IDs (RFC 9146, RFC 9147 §9) -----

/// Moves datagrams until nothing moves, firing the timers until both
/// sides are established (simulated clock); returns the clock.
fn exchange(
    c: &mut DtlsClientConnection,
    s: &mut DtlsServerConnection,
    mut now: Instant,
) -> Instant {
    for _ in 0..64 {
        let to_s = c.take_datagrams(now);
        for d in &to_s {
            s.read_datagram(now, d).unwrap();
        }
        let to_c = s.take_datagrams(now);
        for d in &to_c {
            c.read_datagram(now, d).unwrap();
        }
        if to_s.is_empty() && to_c.is_empty() {
            if c.is_established() && s.is_established() {
                break;
            }
            let Some(t) = [c.next_timeout(), s.next_timeout()]
                .into_iter()
                .flatten()
                .min()
            else {
                break;
            };
            now = now.max(t);
            c.handle_timeout(now).unwrap();
            s.handle_timeout(now).unwrap();
        }
    }
    now
}

fn dtls_pair(
    ca: &Ca,
    client_len: Option<usize>,
    server_len: Option<usize>,
) -> (DtlsClientConnection, DtlsServerConnection, Instant) {
    let mut cb = ClientConfig::builder().trust_anchors(ca.anchors());
    if let Some(l) = client_len {
        cb = cb.dtls_connection_ids(l);
    }
    let mut sb = ServerConfig::builder(ca.server());
    if let Some(l) = server_len {
        sb = sb.dtls_connection_ids(l);
    }
    let now = Instant::now();
    let mut c = DtlsClientConnection::new(&cb.build().unwrap(), HOST, now).unwrap();
    let mut s = DtlsServerConnection::new(&sb.build().unwrap());
    let now = exchange(&mut c, &mut s, now);
    assert!(c.is_established() && s.is_established());
    (c, s, now)
}

#[test]
fn dtls_connection_ids_route_datagrams() {
    let ca = Ca::new("CID CA");
    let (mut c, mut s, mut now) = dtls_pair(&ca, Some(4), Some(8));
    assert!(c.connection_id_negotiated() && s.connection_id_negotiated());
    let server_ids = s.local_connection_ids();
    assert_eq!(server_ids.len(), 1);
    assert_eq!(server_ids[0].len(), 8);
    assert_eq!(c.peer_connection_id(), Some(server_ids[0].clone()));
    assert_eq!(
        s.peer_connection_id(),
        Some(c.local_connection_ids()[0].clone())
    );

    c.send(b"ping").unwrap();
    let d = c.take_datagrams(now).pop().unwrap();
    assert_eq!(
        DtlsServerConnection::datagram_connection_id(&d, 8),
        Some(server_ids[0].as_slice())
    );
    s.read_datagram(now, &d).unwrap();
    assert!(s.last_datagram_is_newest());
    assert_eq!(s.recv().as_deref(), Some(&b"ping"[..]));
    // Replayed: not newer.
    s.read_datagram(now, &d).unwrap();
    assert!(!s.last_datagram_is_newest());

    // New spare IDs announced by the server, then used by the client.
    let new = s
        .send_new_connection_ids(2, ConnectionIdUsage::Spare)
        .unwrap();
    assert_eq!(new.len(), 2);
    assert_eq!(s.local_connection_ids().len(), 3);
    now = exchange(&mut c, &mut s, now);
    assert_eq!(c.spare_peer_connection_ids(), 2);
    assert!(c.use_spare_connection_id());
    c.send(b"new path").unwrap();
    let d = c.take_datagrams(now).pop().unwrap();
    assert_eq!(
        DtlsServerConnection::datagram_connection_id(&d, 8),
        Some(new[0].as_slice())
    );
    s.read_datagram(now, &d).unwrap();
    assert_eq!(s.recv().as_deref(), Some(&b"new path"[..]));

    // The client asks the server for more.
    c.request_connection_ids(3).unwrap();
    let _ = exchange(&mut c, &mut s, now);
    assert_eq!(s.take_connection_id_request(), Some(3));
    assert_eq!(s.take_connection_id_request(), None);
}

#[test]
fn dtls_connection_ids_asymmetric_and_absent() {
    let ca = Ca::new("CID CA");
    // The client receives none, the server's are 4 bytes.
    let (c, s, _) = dtls_pair(&ca, Some(0), Some(4));
    assert!(c.connection_id_negotiated());
    assert!(c.local_connection_ids().is_empty());
    assert_eq!(s.peer_connection_id(), Some(Vec::new()));
    assert_eq!(c.peer_connection_id().map(|v| v.len()), Some(4));

    // Only one side: not negotiated, plain records.
    let (mut c, mut s, now) = dtls_pair(&ca, Some(4), None);
    assert!(!c.connection_id_negotiated() && !s.connection_id_negotiated());
    assert_eq!(c.peer_connection_id(), None);
    assert_eq!(
        c.send_new_connection_ids(1, ConnectionIdUsage::Immediate)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
    assert!(c.request_connection_ids(1).is_err());
    c.send(b"plain").unwrap();
    let d = c.take_datagrams(now).pop().unwrap();
    assert_eq!(DtlsServerConnection::datagram_connection_id(&d, 4), None);
    s.read_datagram(now, &d).unwrap();
    assert_eq!(s.recv().as_deref(), Some(&b"plain"[..]));
}

#[test]
fn dtls_connection_id_settings_are_checked() {
    let ca = Ca::new("CID CA");
    let e = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .dtls_connection_ids(256)
        .build()
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Config);
    let e = ServerConfig::builder(ca.server())
        .dtls_max_datagram_size(300)
        .dtls_connection_ids(64)
        .build()
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Config);
    assert!(
        ServerConfig::builder(ca.server())
            .dtls_max_datagram_size(300)
            .dtls_connection_ids(44)
            .build()
            .is_ok()
    );
}

#[test]
fn imported_psk_in_dtls13() {
    let ca = Ca::new("PSK CA");
    let cc = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .imported_psk(psk(b"dtls"))
        .build()
        .unwrap();
    let sc = ServerConfig::builder(ca.server())
        .imported_psks([psk(b"dtls")])
        .build()
        .unwrap();
    let now = Instant::now();
    let mut c = DtlsClientConnection::new(&cc, HOST, now).unwrap();
    let mut s = DtlsServerConnection::new(&sc);
    let _ = exchange(&mut c, &mut s, now);
    assert!(c.is_established() && s.is_established());
    // Authenticated by the PSK: no server certificate.
    assert!(c.peer_certificates().is_empty());
}

// ----- Parallelism inside one handshake (decisions.md §1.37) -----

#[test]
fn handshake_parallelism_does_not_change_the_outcome() {
    use opentls::{HandshakeParallelism as P, KeyExchangeGroup as G};
    let ca = Ca::new("Parallel CA");
    let other = Ca::new("Other CA");
    for par in [P::Sequential, P::Auto, P::Parallel] {
        for group in [G::X25519MlKem768, G::MlKem1024X448, G::HqcKem256X448] {
            // mTLS both ways, so both sides verify a chain.
            let cc = ClientConfig::builder()
                .trust_anchors(ca.anchors())
                .client_identity(ca.client())
                .key_exchange_groups(&[group])
                .handshake_parallelism(par)
                .build()
                .unwrap();
            let sc = ServerConfig::builder(ca.server())
                .client_auth(ClientAuth::Required(ca.anchors()))
                .key_exchange_groups(&[group])
                .handshake_parallelism(par)
                .build()
                .unwrap();
            let (c, s) = established(&cc, &sc);
            assert_eq!(c.key_exchange_group(), Some(group), "{par:?}");
            assert_eq!(s.key_exchange_group(), Some(group), "{par:?}");
        }
        // An untrusted server chain is refused the same way in every mode.
        let cc = ClientConfig::builder()
            .trust_anchors(other.anchors())
            .handshake_parallelism(par)
            .build()
            .unwrap();
        let sc = ServerConfig::builder(ca.server())
            .handshake_parallelism(par)
            .build()
            .unwrap();
        let (_, _, rc, _) = connect(&cc, &sc);
        let seq_cc = ClientConfig::builder()
            .trust_anchors(other.anchors())
            .handshake_parallelism(P::Sequential)
            .build()
            .unwrap();
        let (_, _, seq_rc, _) = connect(&seq_cc, &sc);
        assert!(rc.is_err());
        assert_eq!(rc, seq_rc, "{par:?}");
    }
    assert_eq!(P::default(), P::Auto);
}
