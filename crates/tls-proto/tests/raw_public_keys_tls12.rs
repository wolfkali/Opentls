//! Raw public keys (RFC 7250) in hardened TLS 1.2 (decisions.md §1.18,
//! §1.36), in memory: `server_certificate_type` / `client_certificate_type`
//! answered in the `ServerHello`, `Certificate` carrying the SPKI alone
//! (RFC 7250 §3), `ServerKeyExchange` and `CertificateVerify` checked with
//! the raw key, fallback to X.509, refusals, deferred verification,
//! resumption, and DTLS 1.2 (same state machines).

#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

mod common;

use common::{Ca, Kind, key, pump};
use std::sync::Arc;
use std::time::Instant;
use tls_proto::alert::AlertDescription;
use tls_proto::client::ClientConnection;
use tls_proto::config::{ClientConfig, ServerConfig};
use tls_proto::dtls::{DtlsConfig, DtlsConnection, DtlsVersion};
use tls_proto::rpk::CertificateType::{self, RawPublicKey, X509};
use tls_proto::server::ServerConnection;
use tls_proto::sign::{CertifiedKey, LocalSigningKey, SingleCert};
use tls_proto::step::{Completion, PendingOperation, Step};
use tls_proto::suites::ProtocolVersion;
use tls_proto::verify::{
    ClientCertVerifier, RawPublicKeyVerifier, ServerCertVerifier, WebPkiVerifier,
};
use tls_proto::{CertificateError, Error};

const HOST: &str = "serveur.example";
const V12: [ProtocolVersion; 1] = [ProtocolVersion::Tls12];
const BOTH: [ProtocolVersion; 2] = [ProtocolVersion::Tls13, ProtocolVersion::Tls12];

/// Key presented alone (no certificate) and its DER SPKI.
fn raw_key(kind: Kind) -> (Arc<CertifiedKey>, Vec<u8>) {
    let k =
        CertifiedKey::raw_public_key(Arc::new(LocalSigningKey::new(key(kind)).unwrap())).unwrap();
    let spki = k.spki().to_vec();
    (Arc::new(k), spki)
}

fn trusting(keys: &[&[u8]]) -> RawPublicKeyVerifier {
    RawPublicKeyVerifier::new(keys).unwrap()
}

fn connect(
    client: ClientConfig,
    server: ServerConfig,
) -> (
    ClientConnection,
    ServerConnection,
    Result<(), Error>,
    Result<(), Error>,
) {
    let mut c = ClientConnection::new(Arc::new(client), HOST).unwrap();
    let mut s = ServerConnection::new(Arc::new(server));
    let (rc, rs) = pump(&mut c, &mut s);
    (c, s, rc, rs)
}

/// TLS 1.2-only client accepting only the server key `spki`.
fn rpk_client(spki: &[u8], types: &[CertificateType]) -> ClientConfig {
    ClientConfig::new(Arc::new(trusting(&[spki])))
        .with_protocol_versions(&V12)
        .unwrap()
        .with_server_certificate_types(types)
        .unwrap()
}

/// TLS 1.2-only server presenting `certified`.
fn rpk_server(certified: Arc<CertifiedKey>, types: &[CertificateType]) -> ServerConfig {
    ServerConfig::new(Arc::new(SingleCert(certified)))
        .with_protocol_versions(&V12)
        .unwrap()
        .with_server_certificate_types(types)
        .unwrap()
}

/// Server requiring (or requesting) a client raw key among `trusted`.
fn mtls_server(
    srv: Arc<CertifiedKey>,
    trusted: &[&[u8]],
    accepted: &[CertificateType],
    mandatory: bool,
) -> ServerConfig {
    let mut v = trusting(trusted);
    if !mandatory {
        v = v.optional();
    }
    rpk_server(srv, &[RawPublicKey])
        .with_client_auth(Arc::new(v))
        .with_client_certificate_types(accepted)
        .unwrap()
}

#[test]
fn server_raw_public_key_each_key_family() {
    for kind in [Kind::Ed25519, Kind::P256, Kind::P384, Kind::Rsa2048] {
        let (srv, spki) = raw_key(kind);
        let (c, s, rc, rs) = connect(
            rpk_client(&spki, &[RawPublicKey, X509]),
            rpk_server(srv, &[RawPublicKey, X509]),
        );
        rc.unwrap();
        rs.unwrap();
        assert!(!c.is_handshaking() && !s.is_handshaking(), "{kind:?}");
        assert_eq!(c.protocol_version(), Some(ProtocolVersion::Tls12));
        assert_eq!(c.server_certificate_type(), RawPublicKey);
        assert_eq!(s.server_certificate_type(), RawPublicKey);
        assert_eq!(c.client_certificate_type(), X509);
        assert_eq!(c.peer_raw_public_key(), Some(spki.as_slice()));
        assert!(c.peer_certificates().is_empty());
        // ServerKeyExchange signature checked with the raw key.
        assert!(c.peer_signature_scheme().is_some(), "{kind:?}");
    }
}

#[test]
fn rpk_negotiated_in_tls12_by_a_dual_version_client() {
    // Client offering TLS 1.3 and 1.2, TLS 1.2-only server.
    let (srv, spki) = raw_key(Kind::Ed25519);
    let client = rpk_client(&spki, &[RawPublicKey])
        .with_protocol_versions(&BOTH)
        .unwrap();
    let (c, _, rc, rs) = connect(client, rpk_server(srv, &[RawPublicKey]));
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.protocol_version(), Some(ProtocolVersion::Tls12));
    assert_eq!(c.peer_raw_public_key(), Some(spki.as_slice()));
}

#[test]
fn certificate_key_presented_as_raw_public_key() {
    let ca = Ca::new("Test CA");
    let cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let spki = cert.spki().to_vec();
    // OCSP and SCTs are not sent with a raw key.
    let client = rpk_client(&spki, &[RawPublicKey])
        .with_ocsp_stapling()
        .with_sct_request();
    let (c, _, rc, rs) = connect(client, rpk_server(cert, &[RawPublicKey, X509]));
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.peer_raw_public_key(), Some(spki.as_slice()));
}

#[test]
fn untrusted_raw_public_key_is_refused() {
    let (srv, _) = raw_key(Kind::Ed25519);
    let (_, other) = raw_key(Kind::Ed25519);
    let (_, _, rc, rs) = connect(
        rpk_client(&other, &[RawPublicKey]),
        rpk_server(srv, &[RawPublicKey]),
    );
    let e = rc.unwrap_err();
    assert_eq!(e.alert(), Some(AlertDescription::CertificateUnknown));
    assert_eq!(
        e.certificate_error(),
        Some(CertificateError::UntrustedRawPublicKey)
    );
    assert_eq!(
        rs.unwrap_err(),
        Error::AlertReceived(AlertDescription::CertificateUnknown)
    );
}

#[test]
fn fallback_to_x509_and_refusals() {
    let ca = Ca::new("Test CA");
    let cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let (_, spki) = raw_key(Kind::Ed25519);
    // Server without the extension: X.509.
    let client = ClientConfig::new(Arc::new(
        trusting(&[&spki]).with_x509(WebPkiVerifier::new(ca.store())),
    ))
    .with_protocol_versions(&V12)
    .unwrap()
    .with_server_certificate_types(&[RawPublicKey, X509])
    .unwrap();
    let server = ServerConfig::new(Arc::new(SingleCert(Arc::clone(&cert))))
        .with_protocol_versions(&V12)
        .unwrap();
    let (c, s, rc, rs) = connect(client, server);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.server_certificate_type(), X509);
    assert_eq!(s.server_certificate_type(), X509);
    assert_eq!(c.peer_certificates().len(), 1);

    // Client without the extension: X.509 from a dual server.
    let client = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())))
        .with_protocol_versions(&V12)
        .unwrap();
    let (c, _, rc, rs) = connect(
        client.clone(),
        rpk_server(Arc::clone(&cert), &[RawPublicKey, X509]),
    );
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.server_certificate_type(), X509);

    // A server holding only a raw key cannot serve that client.
    let (srv, _) = raw_key(Kind::Ed25519);
    let (_, _, rc, rs) = connect(client, rpk_server(srv, &[RawPublicKey]));
    assert_eq!(
        rs.unwrap_err().alert(),
        Some(AlertDescription::HandshakeFailure)
    );
    assert!(rc.is_err());

    // No common server type.
    let client = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())))
        .with_protocol_versions(&V12)
        .unwrap()
        .with_server_certificate_types(&[X509])
        .unwrap();
    let (_, _, rc, rs) = connect(client, rpk_server(cert, &[RawPublicKey]));
    assert_eq!(
        rs.unwrap_err().alert(),
        Some(AlertDescription::UnsupportedCertificate)
    );
    assert_eq!(
        rc.unwrap_err(),
        Error::AlertReceived(AlertDescription::UnsupportedCertificate)
    );
}

#[test]
fn ml_dsa_raw_key_has_no_tls12_scheme() {
    let (srv, spki) = raw_key(Kind::MlDsa65);
    let (_, _, rc, rs) = connect(
        rpk_client(&spki, &[RawPublicKey]),
        rpk_server(srv, &[RawPublicKey]),
    );
    assert_eq!(
        rs.unwrap_err().alert(),
        Some(AlertDescription::HandshakeFailure)
    );
    assert!(rc.is_err());
}

#[test]
fn mutual_authentication_with_raw_public_keys() {
    for kind in [Kind::P256, Kind::Ed25519, Kind::Rsa2048] {
        let (srv, srv_spki) = raw_key(Kind::Ed25519);
        let (cli, cli_spki) = raw_key(kind);
        let client = rpk_client(&srv_spki, &[RawPublicKey])
            .with_client_certificate_types(&[RawPublicKey, X509])
            .unwrap()
            .with_client_auth(cli);
        let (c, s, rc, rs) = connect(
            client,
            mtls_server(srv, &[&cli_spki], &[RawPublicKey, X509], true),
        );
        rc.unwrap();
        rs.unwrap();
        assert_eq!(c.client_certificate_type(), RawPublicKey);
        assert_eq!(s.client_certificate_type(), RawPublicKey);
        assert_eq!(s.peer_raw_public_key(), Some(cli_spki.as_slice()));
        assert!(s.peer_certificates().is_empty());
        // CertificateVerify checked with the raw key.
        assert!(s.peer_signature_scheme().is_some(), "{kind:?}");
    }
}

#[test]
fn client_raw_key_refusals() {
    let (srv, srv_spki) = raw_key(Kind::Ed25519);
    let (cli, cli_spki) = raw_key(Kind::Ed25519);
    let (_, other) = raw_key(Kind::Ed25519);
    let client = || {
        rpk_client(&srv_spki, &[RawPublicKey])
            .with_client_certificate_types(&[RawPublicKey])
            .unwrap()
    };
    // Untrusted client key.
    let (_, _, rc, rs) = connect(
        client().with_client_auth(Arc::clone(&cli)),
        mtls_server(Arc::clone(&srv), &[&other], &[RawPublicKey], true),
    );
    assert_eq!(
        rs.unwrap_err().certificate_error(),
        Some(CertificateError::UntrustedRawPublicKey)
    );
    assert_eq!(
        rc.unwrap_err(),
        Error::AlertReceived(AlertDescription::CertificateUnknown)
    );
    // No key while one is mandatory: empty (zero-length) Certificate,
    // `handshake_failure` (TLS 1.2 has no certificate_required).
    let (_, _, rc, rs) = connect(
        client(),
        mtls_server(Arc::clone(&srv), &[&cli_spki], &[RawPublicKey], true),
    );
    let e = rs.unwrap_err();
    assert_eq!(e.alert(), Some(AlertDescription::HandshakeFailure));
    assert_eq!(e.certificate_error(), Some(CertificateError::Required));
    assert!(rc.is_err());
    // No common client type while a certificate is requested.
    let (_, _, rc, rs) = connect(
        client().with_client_auth(Arc::clone(&cli)),
        mtls_server(Arc::clone(&srv), &[&cli_spki], &[X509], true),
    );
    assert_eq!(
        rs.unwrap_err().alert(),
        Some(AlertDescription::UnsupportedCertificate)
    );
    assert!(rc.is_err());
    // Optional: the client without a key connects.
    let (c, s, rc, rs) = connect(
        client(),
        mtls_server(srv, &[&cli_spki], &[RawPublicKey], false),
    );
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.client_certificate_type(), RawPublicKey);
    assert!(s.peer_raw_public_key().is_none());
}

/// Verifier deferring every raw key verification, on both sides.
struct Later;

impl ServerCertVerifier for Later {
    fn verify_server_cert(
        &self,
        _: &[u8],
        _: &[&[u8]],
        _: &str,
        _: Option<&[u8]>,
    ) -> Result<Step<()>, Error> {
        Err(Error::internal("unexpected X.509"))
    }

    fn verify_server_raw_public_key(&self, _: &[u8], _: &str) -> Result<Step<()>, Error> {
        Ok(Step::Deferred)
    }
}

impl ClientCertVerifier for Later {
    fn mandatory(&self) -> bool {
        true
    }

    fn verify_client_cert(&self, _: &[u8], _: &[&[u8]]) -> Result<Step<()>, Error> {
        Err(Error::internal("unexpected X.509"))
    }

    fn verify_client_raw_public_key(&self, _: &[u8]) -> Result<Step<()>, Error> {
        Ok(Step::Deferred)
    }
}

#[test]
fn raw_key_verification_can_be_deferred() {
    let (srv, spki) = raw_key(Kind::P256);
    let (cli, cli_spki) = raw_key(Kind::P256);
    let client = ClientConfig::new(Arc::new(Later))
        .with_protocol_versions(&V12)
        .unwrap()
        .with_server_certificate_types(&[RawPublicKey])
        .unwrap()
        .with_client_certificate_types(&[RawPublicKey])
        .unwrap()
        .with_client_auth(cli);
    let server = rpk_server(srv, &[RawPublicKey])
        .with_client_auth(Arc::new(Later))
        .with_client_certificate_types(&[RawPublicKey])
        .unwrap();
    let mut c = ClientConnection::new(Arc::new(client), HOST).unwrap();
    let mut s = ServerConnection::new(Arc::new(server));
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    match c.pending_operation() {
        Some(PendingOperation::VerifyServerRawPublicKey {
            spki: got,
            server_name,
        }) => {
            assert_eq!(got, spki.as_slice());
            assert_eq!(server_name, HOST);
        }
        other => panic!("unexpected pending operation {other:?}"),
    }
    c.complete_operation(Completion::Verified(Ok(()))).unwrap();
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    match s.pending_operation() {
        Some(PendingOperation::VerifyClientRawPublicKey { spki: got }) => {
            assert_eq!(got, cli_spki.as_slice());
        }
        other => panic!("unexpected pending operation {other:?}"),
    }
    s.complete_operation(Completion::Verified(Ok(()))).unwrap();
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert!(!c.is_handshaking() && !s.is_handshaking());
    assert_eq!(s.peer_raw_public_key(), Some(cli_spki.as_slice()));
}

#[test]
fn resumed_session_keeps_the_raw_key() {
    let (srv, spki) = raw_key(Kind::Ed25519);
    let (cli, cli_spki) = raw_key(Kind::Ed25519);
    let ticketer = Arc::new(tls_proto::ticket::AeadTicketer::new(3600).unwrap());
    let server = Arc::new(
        rpk_server(Arc::clone(&srv), &[RawPublicKey])
            .with_session_tickets(Arc::clone(&ticketer) as _, 1)
            .unwrap(),
    );
    let client = Arc::new(rpk_client(&spki, &[RawPublicKey]));
    let mut c = ClientConnection::new(Arc::clone(&client), HOST).unwrap();
    let mut s = ServerConnection::new(Arc::clone(&server));
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    let session = c.take_sessions().pop().unwrap();
    let mut c = ClientConnection::with_session(client, HOST, Some(session)).unwrap();
    let mut s = ServerConnection::new(server);
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert!(c.is_resumed());
    assert_eq!(c.peer_raw_public_key(), Some(spki.as_slice()));
    assert_eq!(c.server_certificate_type(), RawPublicKey);

    // Mandatory client raw key: the ticket does not carry it, so the
    // resumption is refused and a full handshake authenticates again.
    let server = Arc::new(
        mtls_server(srv, &[&cli_spki], &[RawPublicKey], true)
            .with_session_tickets(ticketer as _, 1)
            .unwrap(),
    );
    let client = Arc::new(
        rpk_client(&spki, &[RawPublicKey])
            .with_client_certificate_types(&[RawPublicKey])
            .unwrap()
            .with_client_auth(cli),
    );
    let mut c = ClientConnection::new(Arc::clone(&client), HOST).unwrap();
    let mut s = ServerConnection::new(Arc::clone(&server));
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    let session = c.take_sessions().pop().unwrap();
    let mut c = ClientConnection::with_session(client, HOST, Some(session)).unwrap();
    let mut s = ServerConnection::new(server);
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert!(!c.is_resumed());
    assert_eq!(s.peer_raw_public_key(), Some(cli_spki.as_slice()));
}

/// DTLS 1.2 handshake in memory, without losses.
fn dtls12(client: ClientConfig, server: ServerConfig) -> (DtlsConnection, DtlsConnection) {
    let now = Instant::now();
    let dtls = DtlsConfig {
        version: DtlsVersion::Dtls12,
        ..DtlsConfig::default()
    };
    let mut c = DtlsConnection::client(Arc::new(client), HOST, dtls.clone(), None, now).unwrap();
    let mut s = DtlsConnection::server(Arc::new(server), dtls, now).unwrap();
    let mut buf = Vec::new();
    for _ in 0..50 {
        let mut moved = false;
        while c.poll_transmit(now, &mut buf).is_some() {
            moved = true;
            s.recv(now, &buf);
        }
        while s.poll_transmit(now, &mut buf).is_some() {
            moved = true;
            c.recv(now, &buf);
        }
        if !moved {
            break;
        }
    }
    (c, s)
}

#[test]
fn dtls12_mutual_raw_public_keys() {
    let (srv, srv_spki) = raw_key(Kind::P256);
    let (cli, cli_spki) = raw_key(Kind::Ed25519);
    let client = rpk_client(&srv_spki, &[RawPublicKey])
        .with_client_certificate_types(&[RawPublicKey])
        .unwrap()
        .with_client_auth(cli);
    let (mut c, mut s) = dtls12(
        client,
        mtls_server(srv, &[&cli_spki], &[RawPublicKey], true),
    );
    assert!(c.is_established(), "{:?}", c.error());
    assert!(s.is_established(), "{:?}", s.error());
    assert_eq!(c.version(), DtlsVersion::Dtls12);
    assert_eq!(c.server_certificate_type(), RawPublicKey);
    assert_eq!(s.client_certificate_type(), RawPublicKey);
    assert_eq!(c.peer_raw_public_key(), Some(srv_spki.as_slice()));
    assert_eq!(s.peer_raw_public_key(), Some(cli_spki.as_slice()));
    c.send(b"rpk").unwrap();
    let mut buf = Vec::new();
    while c.poll_transmit(Instant::now(), &mut buf).is_some() {
        s.recv(Instant::now(), &buf);
    }
    assert_eq!(s.recv_datagram().as_deref(), Some(&b"rpk"[..]));

    // Untrusted server key.
    let (srv, _) = raw_key(Kind::P256);
    let (c, _) = dtls12(
        rpk_client(&srv_spki, &[RawPublicKey]),
        rpk_server(srv, &[RawPublicKey]),
    );
    assert!(!c.is_established());
    assert_eq!(
        c.error().and_then(Error::certificate_error),
        Some(CertificateError::UntrustedRawPublicKey)
    );
}
