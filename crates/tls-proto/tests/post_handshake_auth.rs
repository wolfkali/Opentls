//! TLS 1.3 post-handshake client authentication (RFC 8446 §4.6.2,
//! decisions.md §1.28), client and server in memory: request after the
//! handshake, answer with or without a certificate, application data in
//! both orders, several requests, deferred signature and verification with
//! a `KeyUpdate` in between, resumption, new session tickets after the
//! answer (decisions.md §1.29), and refusals (extension not
//! offered, TLS 1.2, handshake not finished, request already pending,
//! certificate required, untrusted chain).

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    missing_docs
)]

mod common;

use common::{Ca, Kind, pump};
use std::sync::Arc;
use tls_proto::Error;
use tls_proto::alert::AlertDescription;
use tls_proto::client::ClientConnection;
use tls_proto::config::{ClientConfig, ServerConfig};
use tls_proto::server::ServerConnection;
use tls_proto::sign::{CertifiedKey, SigningKey, SingleCert};
use tls_proto::sigs::SignatureScheme;
use tls_proto::step::{Completion, PendingOperation, Step};
use tls_proto::suites::ProtocolVersion;
use tls_proto::ticket::AeadTicketer;
use tls_proto::verify::{ClientCertVerifier, WebPkiVerifier};

const HOST: &str = "serveur.example";

fn configs(ca: &Ca) -> (ClientConfig, ServerConfig) {
    let cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let client = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())));
    let server = ServerConfig::new(Arc::new(SingleCert(cert)));
    (client, server)
}

fn client_id(ca: &Ca) -> Arc<CertifiedKey> {
    ca.certified(Kind::Ed25519, "DNS:client.example", "clientAuth")
}

fn connect(cc: ClientConfig, sc: ServerConfig) -> (ClientConnection, ServerConnection) {
    let mut c = ClientConnection::new(Arc::new(cc), HOST).unwrap();
    let mut s = ServerConnection::new(Arc::new(sc));
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert!(!c.is_handshaking() && !s.is_handshaking());
    (c, s)
}

fn required(ca: &Ca) -> Arc<dyn ClientCertVerifier> {
    Arc::new(WebPkiVerifier::new(ca.store()))
}

fn optional(ca: &Ca) -> Arc<dyn ClientCertVerifier> {
    Arc::new(WebPkiVerifier::new(ca.store()).optional())
}

fn read_all(
    c: &mut ClientConnection,
    s: &mut ServerConnection,
    server: bool,
    len: usize,
) -> Vec<u8> {
    let mut got = vec![0u8; len];
    let mut n = 0;
    for _ in 0..16 {
        if n == len {
            break;
        }
        n += if server {
            s.recv(&mut got[n..])
        } else {
            c.recv(&mut got[n..])
        };
        let (a, b) = pump(c, s);
        a.unwrap();
        b.unwrap();
    }
    assert_eq!(n, len, "incomplete data");
    got
}

#[test]
fn certificate_obtained_after_the_handshake() {
    let ca = Ca::new("Test CA");
    let (cc, sc) = configs(&ca);
    let cc = cc
        .with_post_handshake_auth()
        .with_client_auth(client_id(&ca));
    let (mut c, mut s) = connect(cc, sc);
    assert!(c.post_handshake_auth_offered());
    assert!(s.post_handshake_auth_offered());
    assert!(s.peer_certificates().is_empty());
    assert_eq!(s.post_handshake_auth_answers(), 0);

    let name = ca.cert.cert().unwrap().subject.raw.to_vec();
    s.request_client_auth(required(&ca), &[name.as_slice()])
        .unwrap();
    assert!(s.post_handshake_auth_pending());
    // Only one request at a time.
    assert_eq!(
        s.request_client_auth(required(&ca), &[]),
        Err(Error::InvalidConfig(
            "post-handshake authentication already pending"
        ))
    );
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert!(!s.post_handshake_auth_pending());
    assert_eq!(s.post_handshake_auth_answers(), 1);
    assert_eq!(s.peer_certificates().len(), 1);
    assert_eq!(s.peer_signature_scheme(), Some(SignatureScheme::Ed25519));
    assert_eq!(c.peer_ca_names(), [name]);

    // The connection goes on, in both directions.
    c.send(b"ping").unwrap();
    s.send(b"pong").unwrap();
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(read_all(&mut c, &mut s, true, 4), b"ping");
    assert_eq!(read_all(&mut c, &mut s, false, 4), b"pong");

    // A second request (new context) succeeds too.
    s.request_client_auth(required(&ca), &[]).unwrap();
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(s.post_handshake_auth_answers(), 2);
    assert_eq!(s.peer_certificates().len(), 1);
}

#[test]
fn application_data_in_both_orders() {
    let ca = Ca::new("Test CA");
    let (cc, sc) = configs(&ca);
    let cc = cc
        .with_post_handshake_auth()
        .with_client_auth(client_id(&ca));
    let (mut c, mut s) = connect(cc, sc);

    // Server data before the request, client data before it reads the
    // request (it crosses the request on the wire).
    s.send(b"before").unwrap();
    c.send(b"request").unwrap();
    s.request_client_auth(required(&ca), &[]).unwrap();
    s.send(b"after").unwrap();
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(s.peer_certificates().len(), 1);
    assert_eq!(read_all(&mut c, &mut s, false, 11), b"beforeafter");
    assert_eq!(read_all(&mut c, &mut s, true, 7), b"request");

    // Client data after its answer, server data after the answer.
    s.request_client_auth(required(&ca), &[]).unwrap();
    let to_client = s.take_tls();
    c.read_tls(&to_client);
    c.process().unwrap();
    c.send(b"body").unwrap();
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    s.send(b"response").unwrap();
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(read_all(&mut c, &mut s, true, 4), b"body");
    assert_eq!(read_all(&mut c, &mut s, false, 8), b"response");
    assert_eq!(s.post_handshake_auth_answers(), 2);
}

#[test]
fn client_without_certificate() {
    let ca = Ca::new("Test CA");
    let (cc, sc) = configs(&ca);
    let cc = cc.with_post_handshake_auth();
    // Optional: empty answer accepted.
    let (mut c, mut s) = connect(cc.clone(), sc.clone());
    s.request_client_auth(optional(&ca), &[]).unwrap();
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert!(s.peer_certificates().is_empty());
    assert_eq!(s.post_handshake_auth_answers(), 1);
    assert!(!s.post_handshake_auth_pending());
    // Required: certificate_required.
    let (mut c, mut s) = connect(cc, sc);
    s.request_client_auth(required(&ca), &[]).unwrap();
    let (rc, rs) = pump(&mut c, &mut s);
    assert_eq!(
        rs.unwrap_err().alert(),
        Some(AlertDescription::CertificateRequired)
    );
    assert_eq!(
        rc.unwrap_err(),
        Error::AlertReceived(AlertDescription::CertificateRequired)
    );
}

#[test]
fn untrusted_client_chain_is_refused() {
    let ca = Ca::new("Test CA");
    let other = Ca::new("Other CA");
    let (cc, sc) = configs(&ca);
    let cc = cc
        .with_post_handshake_auth()
        .with_client_auth(client_id(&other));
    let (mut c, mut s) = connect(cc, sc);
    s.request_client_auth(required(&ca), &[]).unwrap();
    let (rc, rs) = pump(&mut c, &mut s);
    assert!(rs.is_err());
    assert!(rc.is_err());
}

#[test]
fn refusals_without_extension_or_outside_tls13() {
    let ca = Ca::new("Test CA");
    let (cc, sc) = configs(&ca);
    // Extension not offered.
    let mut c = ClientConnection::new(Arc::new(cc.clone()), HOST).unwrap();
    let mut s = ServerConnection::new(Arc::new(sc.clone()));
    // Handshake not finished.
    assert_eq!(
        s.request_client_auth(required(&ca), &[]),
        Err(Error::InvalidConfig("handshake not finished"))
    );
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert!(!c.post_handshake_auth_offered());
    assert!(!s.post_handshake_auth_offered());
    assert_eq!(
        s.request_client_auth(required(&ca), &[]),
        Err(Error::InvalidConfig(
            "post_handshake_auth not offered by the client"
        ))
    );
    assert!(!s.wants_write());
    // TLS 1.2: no post-handshake authentication.
    let both = [ProtocolVersion::Tls13, ProtocolVersion::Tls12];
    let cc12 = cc
        .clone()
        .with_post_handshake_auth()
        .with_protocol_versions(&both)
        .unwrap();
    let sc12 = sc
        .clone()
        .with_protocol_versions(&[ProtocolVersion::Tls12])
        .unwrap();
    let (_, mut s) = connect(cc12, sc12);
    assert_eq!(s.protocol_version(), Some(ProtocolVersion::Tls12));
    assert!(!s.post_handshake_auth_offered());
    assert!(s.request_client_auth(required(&ca), &[]).is_err());
    // Closed connection.
    let (_, mut s) = connect(cc.with_post_handshake_auth(), sc);
    s.close().unwrap();
    assert_eq!(
        s.request_client_auth(required(&ca), &[]),
        Err(Error::ConnectionClosed)
    );
}

#[test]
fn key_update_before_the_request() {
    let ca = Ca::new("Test CA");
    let (cc, sc) = configs(&ca);
    let cc = cc
        .with_post_handshake_auth()
        .with_client_auth(client_id(&ca));
    let (mut c, mut s) = connect(cc, sc);
    c.key_update(true).unwrap();
    s.key_update(false).unwrap();
    s.request_client_auth(required(&ca), &[]).unwrap();
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(s.peer_certificates().len(), 1);
    c.send(b"x").unwrap();
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(read_all(&mut c, &mut s, true, 1), b"x");
}

#[test]
fn after_resumption() {
    let ca = Ca::new("Test CA");
    let (cc, sc) = configs(&ca);
    let cc = cc
        .with_post_handshake_auth()
        .with_client_auth(client_id(&ca));
    let sc = sc
        .with_session_tickets(Arc::new(AeadTicketer::new(3600).unwrap()), 1)
        .unwrap();
    let (mut c, _) = connect(cc.clone(), sc.clone());
    let session = c.take_sessions().pop().unwrap();
    let mut c = ClientConnection::with_session(Arc::new(cc), HOST, Some(session)).unwrap();
    let mut s = ServerConnection::new(Arc::new(sc));
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert!(s.is_resumed());
    s.request_client_auth(required(&ca), &[]).unwrap();
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(s.peer_certificates().len(), 1);
}

#[test]
fn new_tickets_after_the_answer() {
    let ca = Ca::new("Test CA");
    let (cc, sc) = configs(&ca);
    let cc = cc
        .with_post_handshake_auth()
        .with_client_auth(client_id(&ca));
    // Server verifier (post-handshake only): a resumed session's client
    // chain is accepted only under its trust generation.
    let sc = sc
        .with_client_auth(optional(&ca))
        .with_post_handshake_client_auth_only()
        .with_session_tickets(Arc::new(AeadTicketer::new(3600).unwrap()), 2)
        .unwrap();
    let (mut c, mut s) = connect(cc.clone(), sc.clone());
    let before = c.take_sessions();
    assert_eq!(before.len(), 2, "tickets of the handshake");

    // Optional request answered: as many tickets again (as OpenSSL), after
    // the client's `Finished` was checked.
    s.request_client_auth(optional(&ca), &[]).unwrap();
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(s.peer_certificates().len(), 1);
    c.send(b"x").unwrap();
    s.send(b"y").unwrap();
    assert_eq!(read_all(&mut c, &mut s, false, 1), b"y");
    let after = c.take_sessions();
    assert_eq!(after.len(), 2, "tickets after the answer");

    // A second request: two more.
    s.request_client_auth(optional(&ca), &[]).unwrap();
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.take_sessions().len(), 2);

    // Resumed with a ticket of the answer: the client certificate comes
    // with the session, no new request.
    let resume = |session| {
        let mut c =
            ClientConnection::with_session(Arc::new(cc.clone()), HOST, Some(session)).unwrap();
        let mut s = ServerConnection::new(Arc::new(sc.clone()));
        let (rc, rs) = pump(&mut c, &mut s);
        rc.unwrap();
        rs.unwrap();
        assert!(s.is_resumed());
        s.peer_certificates().len()
    };
    assert_eq!(resume(after.into_iter().next().unwrap()), 1);
    // Resumed with a ticket of the handshake: no client certificate.
    assert_eq!(resume(before.into_iter().next().unwrap()), 0);
}

#[test]
fn no_ticket_after_a_failed_answer() {
    let ca = Ca::new("Test CA");
    let (cc, sc) = configs(&ca);
    // No client certificate: the mandatory request fails.
    let cc = cc.with_post_handshake_auth();
    let sc = sc
        .with_session_tickets(Arc::new(AeadTicketer::new(3600).unwrap()), 2)
        .unwrap();
    let (mut c, mut s) = connect(cc, sc);
    assert_eq!(c.take_sessions().len(), 2);
    s.request_client_auth(required(&ca), &[]).unwrap();
    let (_, rs) = pump(&mut c, &mut s);
    assert!(rs.is_err());
    let _ = pump(&mut c, &mut s);
    assert!(c.take_sessions().is_empty());
}

/// Verifier that always defers.
struct LaterVerifier;

impl ClientCertVerifier for LaterVerifier {
    fn mandatory(&self) -> bool {
        true
    }
    fn verify_client_cert(&self, _: &[u8], _: &[&[u8]]) -> Result<Step<()>, Error> {
        Ok(Step::Deferred)
    }
}

/// Key that always defers.
struct LaterKey(Arc<CertifiedKey>);

impl SigningKey for LaterKey {
    fn schemes(&self) -> &[SignatureScheme] {
        self.0.key().schemes()
    }
    fn sign(&self, _: SignatureScheme, _: &[u8]) -> Result<Step<Vec<u8>>, Error> {
        Ok(Step::Deferred)
    }
}

#[test]
fn deferred_signature_and_verification_with_key_update() {
    let ca = Ca::new("Test CA");
    let real = client_id(&ca);
    let later = Arc::new(
        CertifiedKey::new(real.chain().to_vec(), Arc::new(LaterKey(Arc::clone(&real)))).unwrap(),
    );
    let (cc, sc) = configs(&ca);
    let cc = cc.with_post_handshake_auth().with_client_auth(later);
    let (mut c, mut s) = connect(cc, sc);
    s.request_client_auth(Arc::new(LaterVerifier), &[]).unwrap();
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    // The client waits for its signature; nothing of the answer left yet.
    let Some(PendingOperation::Sign { scheme, message }) = c.pending_operation() else {
        panic!("signature expected");
    };
    let sig = match real.key().sign(scheme, message).unwrap() {
        Step::Ready(s) => s,
        Step::Deferred => panic!("local key deferred"),
    };
    assert!(s.pending_operation().is_none());
    // Meanwhile: application data and a KeyUpdate (the Finished takes the
    // new key).
    c.send(b"meanwhile").unwrap();
    c.key_update(false).unwrap();
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(read_all(&mut c, &mut s, true, 9), b"meanwhile");
    // A wrong completion changes nothing.
    assert!(matches!(
        c.complete_operation(Completion::Verified(Ok(()))),
        Err(Error::InvalidConfig(_))
    ));
    c.complete_operation(Completion::Signed(Ok(sig))).unwrap();
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    // The server verifies later.
    let Some(PendingOperation::VerifyClientCertificate {
        end_entity,
        intermediates,
    }) = s.pending_operation()
    else {
        panic!("verification expected");
    };
    let r = WebPkiVerifier::new(ca.store())
        .verify_client_cert(end_entity, &intermediates)
        .map(|_| ());
    assert!(matches!(
        s.complete_operation(Completion::Signed(Ok(vec![1]))),
        Err(Error::InvalidConfig(_))
    ));
    s.complete_operation(Completion::Verified(r)).unwrap();
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert!(!s.post_handshake_auth_pending());
    assert_eq!(s.peer_certificates().len(), 1);
    s.send(b"ok").unwrap();
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(read_all(&mut c, &mut s, false, 2), b"ok");
}

#[test]
fn post_handshake_only_server() {
    let ca = Ca::new("Test CA");
    let (cc, sc) = configs(&ca);
    let cc = cc
        .with_post_handshake_auth()
        .with_client_auth(client_id(&ca));
    let sc = sc
        .with_client_auth(required(&ca))
        .with_post_handshake_client_auth_only();
    // No certificate requested during the handshake, even if required.
    let (mut c, mut s) = connect(cc.clone(), sc.clone());
    assert!(s.peer_certificates().is_empty());
    assert_eq!(s.certificate_requests_sent(), 0);
    s.request_client_auth(required(&ca), &[]).unwrap();
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(s.certificate_requests_sent(), 1);
    assert_eq!(s.peer_certificates().len(), 1);
    // Without the option: requested (and counted) during the handshake.
    let (_, sc) = configs(&ca);
    let (_, s) = connect(cc, sc.with_client_auth(required(&ca)));
    assert_eq!(s.certificate_requests_sent(), 1);
    assert_eq!(s.peer_certificates().len(), 1);
}
