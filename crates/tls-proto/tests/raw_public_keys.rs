//! Raw public keys (RFC 7250) in TLS 1.3 between the OpenTLS client and
//! server, in memory: negotiation of `server_certificate_type` and
//! `client_certificate_type` (preferences, fallback to X.509 when one side
//! does not offer, refusal without a common type), verification against the
//! configured keys, mutual authentication, deferred verification,
//! resumption, and TLS 1.2 (X.509 only).

#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

mod common;

use common::{Ca, Kind, key, pump};
use std::sync::Arc;
use tls_proto::alert::AlertDescription;
use tls_proto::client::ClientConnection;
use tls_proto::config::{ClientConfig, ServerConfig};
use tls_proto::rpk::CertificateType::{RawPublicKey, X509};
use tls_proto::server::ServerConnection;
use tls_proto::sign::{CertifiedKey, LocalSigningKey, SingleCert};
use tls_proto::step::{Completion, PendingOperation, Step};
use tls_proto::suites::ProtocolVersion;
use tls_proto::verify::{RawPublicKeyVerifier, ServerCertVerifier, WebPkiVerifier};
use tls_proto::{CertificateError, Error};

const HOST: &str = "serveur.example";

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

/// Client accepting only the server key `spki`, offering `types`.
fn rpk_client(spki: &[u8], types: &[tls_proto::rpk::CertificateType]) -> ClientConfig {
    ClientConfig::new(Arc::new(trusting(&[spki])))
        .with_server_certificate_types(types)
        .unwrap()
}

/// Server presenting `certified`, with the server types `types`.
fn rpk_server(
    certified: Arc<CertifiedKey>,
    types: &[tls_proto::rpk::CertificateType],
) -> ServerConfig {
    ServerConfig::new(Arc::new(SingleCert(certified)))
        .with_server_certificate_types(types)
        .unwrap()
}

#[test]
fn server_raw_public_key_each_key_family() {
    for kind in [Kind::Ed25519, Kind::P256, Kind::MlDsa65] {
        let (srv, spki) = raw_key(kind);
        let (c, s, rc, rs) = connect(
            rpk_client(&spki, &[RawPublicKey, X509]),
            rpk_server(srv, &[RawPublicKey, X509]),
        );
        rc.unwrap();
        rs.unwrap();
        assert!(!c.is_handshaking() && !s.is_handshaking(), "{kind:?}");
        assert_eq!(c.server_certificate_type(), RawPublicKey);
        assert_eq!(s.server_certificate_type(), RawPublicKey);
        assert_eq!(c.client_certificate_type(), X509);
        assert_eq!(c.peer_raw_public_key(), Some(spki.as_slice()));
        assert!(c.peer_certificates().is_empty());
        assert!(s.peer_raw_public_key().is_none());
    }
}

#[test]
fn certificate_key_presented_as_raw_public_key() {
    // A server holding a certificate sends its certificate's key.
    let ca = Ca::new("Test CA");
    let cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let spki = cert.spki().to_vec();
    let (c, _, rc, rs) = connect(
        rpk_client(&spki, &[RawPublicKey]),
        rpk_server(cert, &[RawPublicKey, X509]),
    );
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
fn default_verifier_refuses_raw_public_keys() {
    // A verifier that does not override the raw-key method refuses.
    let ca = Ca::new("Test CA");
    let (srv, _) = raw_key(Kind::Ed25519);
    let client = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())))
        .with_server_certificate_types(&[RawPublicKey, X509])
        .unwrap();
    let (_, _, rc, _) = connect(client, rpk_server(srv, &[RawPublicKey]));
    assert_eq!(
        rc.unwrap_err().alert(),
        Some(AlertDescription::CertificateUnknown)
    );
}

#[test]
fn server_without_the_extension_falls_back_to_x509() {
    let ca = Ca::new("Test CA");
    let cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let (_, spki) = raw_key(Kind::Ed25519);
    // Client accepting both, X.509 through the attached chain verifier.
    let client = ClientConfig::new(Arc::new(
        trusting(&[&spki]).with_x509(WebPkiVerifier::new(ca.store())),
    ))
    .with_server_certificate_types(&[RawPublicKey, X509])
    .unwrap();
    let server = ServerConfig::new(Arc::new(SingleCert(Arc::clone(&cert))));
    let (c, s, rc, rs) = connect(client, server);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.server_certificate_type(), X509);
    assert_eq!(s.server_certificate_type(), X509);
    assert_eq!(c.peer_certificates().len(), 1);
    assert!(c.peer_raw_public_key().is_none());

    // Client offering raw keys only, without a chain verifier: the X.509
    // chain of a server that ignores the extension is refused.
    let server = ServerConfig::new(Arc::new(SingleCert(cert)));
    let (_, _, rc, _) = connect(rpk_client(&spki, &[RawPublicKey]), server);
    assert_eq!(
        rc.unwrap_err().alert(),
        Some(AlertDescription::UnsupportedCertificate)
    );
}

#[test]
fn client_without_the_extension_gets_x509() {
    let ca = Ca::new("Test CA");
    let cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let client = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())));
    let (c, s, rc, rs) = connect(client.clone(), rpk_server(cert, &[RawPublicKey, X509]));
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.server_certificate_type(), X509);
    assert_eq!(s.server_certificate_type(), X509);

    // A server holding only a raw key cannot serve that client.
    let (srv, _) = raw_key(Kind::Ed25519);
    let (_, _, rc, rs) = connect(client, rpk_server(srv, &[RawPublicKey]));
    assert_eq!(
        rs.unwrap_err().alert(),
        Some(AlertDescription::HandshakeFailure)
    );
    assert!(rc.is_err());
}

#[test]
fn no_common_server_type_is_refused() {
    let ca = Ca::new("Test CA");
    let cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let client = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())))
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
fn server_preference_wins_for_the_server_type() {
    let ca = Ca::new("Test CA");
    let cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let spki = cert.spki().to_vec();
    let verifier = || trusting(&[&spki]).with_x509(WebPkiVerifier::new(ca.store()));
    let client = |types| {
        ClientConfig::new(Arc::new(verifier()))
            .with_server_certificate_types(types)
            .unwrap()
    };
    let (c, _, rc, _) = connect(
        client(&[X509, RawPublicKey]),
        rpk_server(Arc::clone(&cert), &[RawPublicKey, X509]),
    );
    rc.unwrap();
    assert_eq!(c.server_certificate_type(), RawPublicKey);
    let (c, _, rc, _) = connect(
        client(&[RawPublicKey, X509]),
        rpk_server(cert, &[X509, RawPublicKey]),
    );
    rc.unwrap();
    assert_eq!(c.server_certificate_type(), X509);
}

/// Server requiring (or requesting) a client raw key among `trusted`.
fn mtls_server(
    srv: Arc<CertifiedKey>,
    trusted: &[&[u8]],
    accepted: &[tls_proto::rpk::CertificateType],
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
fn mutual_authentication_with_raw_public_keys() {
    let (srv, srv_spki) = raw_key(Kind::Ed25519);
    let (cli, cli_spki) = raw_key(Kind::P256);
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
}

#[test]
fn untrusted_client_raw_public_key_is_refused() {
    let (srv, srv_spki) = raw_key(Kind::Ed25519);
    let (cli, _) = raw_key(Kind::Ed25519);
    let (_, other) = raw_key(Kind::Ed25519);
    let client = rpk_client(&srv_spki, &[RawPublicKey])
        .with_client_certificate_types(&[RawPublicKey])
        .unwrap()
        .with_client_auth(cli);
    let (_, _, rc, rs) = connect(client, mtls_server(srv, &[&other], &[RawPublicKey], true));
    assert_eq!(
        rs.unwrap_err().certificate_error(),
        Some(CertificateError::UntrustedRawPublicKey)
    );
    assert_eq!(
        rc.unwrap_err(),
        Error::AlertReceived(AlertDescription::CertificateUnknown)
    );
}

#[test]
fn client_type_follows_the_client_preference() {
    let (srv, srv_spki) = raw_key(Kind::Ed25519);
    let (cli, cli_spki) = raw_key(Kind::Ed25519);
    // Client prefers X.509 but holds a raw key only: it answers with an
    // empty Certificate, refused by a mandatory verifier.
    let client = rpk_client(&srv_spki, &[RawPublicKey])
        .with_client_certificate_types(&[X509, RawPublicKey])
        .unwrap()
        .with_client_auth(Arc::clone(&cli));
    let (c, _, rc, rs) = connect(
        client,
        mtls_server(Arc::clone(&srv), &[&cli_spki], &[RawPublicKey, X509], true),
    );
    assert_eq!(c.client_certificate_type(), X509);
    assert_eq!(
        rs.unwrap_err().alert(),
        Some(AlertDescription::CertificateRequired)
    );
    assert!(rc.is_err());

    // No common client type: refused when a certificate is requested.
    let client = rpk_client(&srv_spki, &[RawPublicKey])
        .with_client_certificate_types(&[RawPublicKey])
        .unwrap()
        .with_client_auth(Arc::clone(&cli));
    let (_, _, rc, rs) = connect(
        client.clone(),
        mtls_server(Arc::clone(&srv), &[&cli_spki], &[X509], true),
    );
    assert_eq!(
        rs.unwrap_err().alert(),
        Some(AlertDescription::UnsupportedCertificate)
    );
    assert!(rc.is_err());

    // ... and ignored when none is requested.
    let (c, s, rc, rs) = connect(client, rpk_server(srv, &[RawPublicKey]));
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.client_certificate_type(), X509);
    assert_eq!(s.client_certificate_type(), X509);
}

#[test]
fn optional_client_raw_key_may_be_absent() {
    let (srv, srv_spki) = raw_key(Kind::Ed25519);
    let (_, cli_spki) = raw_key(Kind::Ed25519);
    let client = rpk_client(&srv_spki, &[RawPublicKey])
        .with_client_certificate_types(&[RawPublicKey])
        .unwrap();
    let (c, s, rc, rs) = connect(
        client,
        mtls_server(srv, &[&cli_spki], &[RawPublicKey], false),
    );
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.client_certificate_type(), RawPublicKey);
    assert!(s.peer_raw_public_key().is_none());
}

/// Verifier deferring every raw key verification.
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

#[test]
fn raw_key_verification_can_be_deferred() {
    let (srv, spki) = raw_key(Kind::Ed25519);
    let client = ClientConfig::new(Arc::new(Later))
        .with_server_certificate_types(&[RawPublicKey])
        .unwrap();
    let mut c = ClientConnection::new(Arc::new(client), HOST).unwrap();
    let mut s = ServerConnection::new(Arc::new(rpk_server(srv, &[RawPublicKey])));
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
    assert!(!c.is_handshaking() && !s.is_handshaking());
}

#[test]
fn resumed_session_keeps_the_raw_key() {
    let (srv, spki) = raw_key(Kind::Ed25519);
    let server = rpk_server(srv, &[RawPublicKey])
        .with_session_tickets(
            Arc::new(tls_proto::ticket::AeadTicketer::new(3600).unwrap()),
            1,
        )
        .unwrap();
    let client = Arc::new(rpk_client(&spki, &[RawPublicKey]));
    let server = Arc::new(server);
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
}

#[test]
fn tls12_uses_x509_only() {
    let ca = Ca::new("Test CA");
    let cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let spki = cert.spki().to_vec();
    let v12 = [ProtocolVersion::Tls12];
    let both = [ProtocolVersion::Tls13, ProtocolVersion::Tls12];
    // TLS 1.2-only client: the extension is not offered, X.509 is used.
    let client = ClientConfig::new(Arc::new(
        trusting(&[&spki]).with_x509(WebPkiVerifier::new(ca.store())),
    ))
    .with_protocol_versions(&v12)
    .unwrap()
    .with_server_certificate_types(&[RawPublicKey, X509])
    .unwrap();
    let server = rpk_server(Arc::clone(&cert), &[RawPublicKey, X509])
        .with_protocol_versions(&both)
        .unwrap();
    let (c, _, rc, rs) = connect(client, server);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.protocol_version(), Some(ProtocolVersion::Tls12));
    assert_eq!(c.server_certificate_type(), X509);
    assert_eq!(c.peer_certificates().len(), 1);

    // A TLS 1.2 server holding only a raw key fails the handshake.
    let (srv, spki) = raw_key(Kind::P256);
    let client = rpk_client(&spki, &[RawPublicKey])
        .with_protocol_versions(&both)
        .unwrap();
    let server = rpk_server(srv, &[RawPublicKey])
        .with_protocol_versions(&v12)
        .unwrap();
    let (_, _, rc, rs) = connect(client, server);
    assert_eq!(
        rs.unwrap_err().alert(),
        Some(AlertDescription::HandshakeFailure)
    );
    assert!(rc.is_err());
}

#[test]
fn configuration_is_checked() {
    let (_, spki) = raw_key(Kind::Ed25519);
    let c = ClientConfig::new(Arc::new(trusting(&[&spki])));
    assert!(c.clone().with_server_certificate_types(&[]).is_err());
    assert!(
        c.with_client_certificate_types(&[RawPublicKey, RawPublicKey])
            .is_err()
    );
    assert!(RawPublicKeyVerifier::new(&[]).is_err());
    assert!(RawPublicKeyVerifier::new(&[&[0x30, 0x00]]).is_err());
}
