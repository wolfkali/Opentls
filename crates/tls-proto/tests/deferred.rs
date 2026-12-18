//! Suspendable steps: certificate verification and signature
//! deferred on both sides, completed later by the caller; refusal
//! of an unexpected completion; failure reported by the caller.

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
use tls_proto::verify::{ClientCertVerifier, ServerCertVerifier, WebPkiVerifier};

const HOST: &str = "serveur.example";

/// Verifier that always defers.
struct LaterVerifier;

impl ServerCertVerifier for LaterVerifier {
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

impl ClientCertVerifier for LaterVerifier {
    fn mandatory(&self) -> bool {
        true
    }
    fn verify_client_cert(&self, _: &[u8], _: &[&[u8]]) -> Result<Step<()>, Error> {
        Ok(Step::Deferred)
    }
}

/// Key that always defers; the real key signs when the test asks.
struct LaterKey(Arc<CertifiedKey>);

impl SigningKey for LaterKey {
    fn schemes(&self) -> &[SignatureScheme] {
        self.0.key().schemes()
    }
    fn sign(&self, _: SignatureScheme, _: &[u8]) -> Result<Step<Vec<u8>>, Error> {
        Ok(Step::Deferred)
    }
}

/// Signs immediately with the real key.
fn really_sign(real: &CertifiedKey, scheme: SignatureScheme, message: &[u8]) -> Vec<u8> {
    match real.key().sign(scheme, message).unwrap() {
        Step::Ready(s) => s,
        Step::Deferred => panic!("local key deferred"),
    }
}

/// Completes pending operations on both sides (verifications by
/// `pki-x509`, signatures by the real keys) until the end.
fn finish(
    c: &mut ClientConnection,
    s: &mut ServerConnection,
    real_server: &CertifiedKey,
    real_client: &CertifiedKey,
    ca: &Ca,
    seen: &mut Vec<&'static str>,
) {
    let verifier = WebPkiVerifier::new(ca.store());
    for _ in 0..16 {
        let (rc, rs) = pump(c, s);
        rc.unwrap();
        rs.unwrap();
        let done = match s.pending_operation() {
            Some(PendingOperation::Sign { scheme, message }) => {
                seen.push("server signature");
                let sig = really_sign(real_server, scheme, message);
                Some((true, Completion::Signed(Ok(sig))))
            }
            Some(PendingOperation::VerifyClientCertificate {
                end_entity,
                intermediates,
            }) => {
                seen.push("client verification");
                let r = verifier
                    .verify_client_cert(end_entity, &intermediates)
                    .map(|_| ());
                Some((true, Completion::Verified(r)))
            }
            Some(other) => panic!("unexpected server operation: {other:?}"),
            None => match c.pending_operation() {
                Some(PendingOperation::VerifyServerCertificate {
                    end_entity,
                    intermediates,
                    server_name,
                    ocsp_response,
                }) => {
                    seen.push("server verification");
                    let r = verifier
                        .verify_server_cert(end_entity, &intermediates, server_name, ocsp_response)
                        .map(|_| ());
                    Some((false, Completion::Verified(r)))
                }
                Some(PendingOperation::Sign { scheme, message }) => {
                    seen.push("client signature");
                    let sig = really_sign(real_client, scheme, message);
                    Some((false, Completion::Signed(Ok(sig))))
                }
                Some(other) => panic!("unexpected client operation: {other:?}"),
                None => None,
            },
        };
        match done {
            Some((true, comp)) => s.complete_operation(comp).unwrap(),
            Some((false, comp)) => c.complete_operation(comp).unwrap(),
            None if !c.is_handshaking() && !s.is_handshaking() => return,
            None => {}
        }
    }
    panic!("handshake stuck");
}

/// Configurations where everything is deferred.
fn deferred_configs(
    ca: &Ca,
) -> (
    ClientConfig,
    ServerConfig,
    Arc<CertifiedKey>,
    Arc<CertifiedKey>,
) {
    let real_server = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let real_client = ca.certified(Kind::Ed25519, "DNS:client.example", "clientAuth");
    let later_server = Arc::new(
        CertifiedKey::new(
            real_server.chain().to_vec(),
            Arc::new(LaterKey(Arc::clone(&real_server))),
        )
        .unwrap(),
    );
    let later_client = Arc::new(
        CertifiedKey::new(
            real_client.chain().to_vec(),
            Arc::new(LaterKey(Arc::clone(&real_client))),
        )
        .unwrap(),
    );
    let cc = ClientConfig::new(Arc::new(LaterVerifier)).with_client_auth(later_client);
    let sc = ServerConfig::new(Arc::new(SingleCert(later_server)))
        .with_client_auth(Arc::new(LaterVerifier));
    (cc, sc, real_server, real_client)
}

#[test]
fn every_step_can_be_deferred() {
    let ca = Ca::new("Test CA");
    let (cc, sc, real_server, real_client) = deferred_configs(&ca);
    let mut c = ClientConnection::new(Arc::new(cc), HOST).unwrap();
    let mut s = ServerConnection::new(Arc::new(sc));
    let mut seen = Vec::new();
    finish(&mut c, &mut s, &real_server, &real_client, &ca, &mut seen);
    // The certificate leaves before its signature: the peer verifies it while
    // the signature is being made.
    assert_eq!(
        seen,
        [
            "server signature",
            "server verification",
            "client verification",
            "client signature"
        ]
    );
    assert_eq!(s.peer_certificates().len(), 1);
    c.send(b"ok").unwrap();
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    let mut buf = [0u8; 4];
    assert_eq!(s.recv(&mut buf), 2);
}

#[test]
fn suspended_connection_waits_and_checks_completions() {
    let ca = Ca::new("Test CA");
    let (cc, sc, _, _) = deferred_configs(&ca);
    let mut c = ClientConnection::new(Arc::new(cc), HOST).unwrap();
    let mut s = ServerConnection::new(Arc::new(sc));
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    // The server waits for its signature; the client, which has already received
    // the certificate, waits for its verification.
    assert!(matches!(
        s.pending_operation(),
        Some(PendingOperation::Sign { .. })
    ));
    assert!(matches!(
        c.pending_operation(),
        Some(PendingOperation::VerifyServerCertificate { .. })
    ));
    assert!(c.is_handshaking());
    // Completion of the wrong type: refused with no effect.
    assert!(matches!(
        s.complete_operation(Completion::Verified(Ok(()))),
        Err(Error::InvalidConfig(_))
    ));
    assert!(matches!(
        c.complete_operation(Completion::Signed(Ok(vec![1]))),
        Err(Error::InvalidConfig(_))
    ));
    assert!(s.pending_operation().is_some());
    assert!(c.pending_operation().is_some());
    // Failure reported by the application: alert and connection lost.
    let e = s.complete_operation(Completion::Signed(Err(Error::InvalidConfig("hsm"))));
    assert_eq!(
        e.unwrap_err().alert(),
        Some(AlertDescription::InternalError)
    );
    assert!(s.pending_operation().is_none());
    // The suspended client reads the alert only after its own operation.
    let (rc, _) = pump(&mut c, &mut s);
    rc.unwrap();
    let rc = c.complete_operation(Completion::Verified(Ok(())));
    assert_eq!(
        rc,
        Err(Error::AlertReceived(AlertDescription::InternalError))
    );
}

#[test]
fn deferred_verification_failure_sends_its_alert() {
    let ca = Ca::new("Test CA");
    let (cc, sc, real_server, _) = deferred_configs(&ca);
    let mut c = ClientConnection::new(Arc::new(cc), HOST).unwrap();
    let mut s = ServerConnection::new(Arc::new(sc));
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    let Some(PendingOperation::Sign { scheme, message }) = s.pending_operation() else {
        panic!("signature expected");
    };
    let sig = really_sign(&real_server, scheme, message);
    s.complete_operation(Completion::Signed(Ok(sig))).unwrap();
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert!(matches!(
        c.pending_operation(),
        Some(PendingOperation::VerifyServerCertificate {
            server_name: HOST,
            ..
        })
    ));
    let bad = Error::protocol(AlertDescription::UnknownCa, "refused by the application");
    assert_eq!(
        c.complete_operation(Completion::Verified(Err(bad))),
        Err(bad)
    );
    let (_, rs) = pump(&mut c, &mut s);
    assert_eq!(rs, Err(Error::AlertReceived(AlertDescription::UnknownCa)));
}

/// OCSP response supplied on demand; counts the calls.
struct Responder(std::sync::atomic::AtomicUsize);

impl tls_proto::sign::OcspResponder for Responder {
    fn response(&self, _: &CertifiedKey) -> Result<Option<Vec<u8>>, Error> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(Some(b"ocsp response".to_vec()))
    }
}

/// `OcspResponder`: called only if the client asks for stapling;
/// the response reaches the client's verifier (TLS 1.3 and 1.2).
#[test]
fn ocsp_responder_on_request() {
    use tls_proto::suites::ProtocolVersion;
    let ca = Ca::new("OCSP CA");
    let cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    for (version, request) in [
        (ProtocolVersion::Tls13, true),
        (ProtocolVersion::Tls13, false),
        (ProtocolVersion::Tls12, true),
    ] {
        let responder = Arc::new(Responder(std::sync::atomic::AtomicUsize::new(0)));
        let sc = ServerConfig::new(Arc::new(SingleCert(Arc::clone(&cert))))
            .with_protocol_versions(&[version])
            .unwrap()
            .with_ocsp_responder(responder.clone());
        let mut cc = ClientConfig::new(Arc::new(LaterVerifier))
            .with_protocol_versions(&[version])
            .unwrap();
        if request {
            cc = cc.with_ocsp_stapling();
        }
        let mut c = ClientConnection::new(Arc::new(cc), HOST).unwrap();
        let mut s = ServerConnection::new(Arc::new(sc));
        let mut seen = None;
        for _ in 0..8 {
            let (rc, rs) = pump(&mut c, &mut s);
            rc.unwrap();
            rs.unwrap();
            if let Some(PendingOperation::VerifyServerCertificate { ocsp_response, .. }) =
                c.pending_operation()
            {
                seen = Some(ocsp_response.map(<[u8]>::to_vec));
                c.complete_operation(Completion::Verified(Ok(()))).unwrap();
            }
        }
        assert!(!c.is_handshaking() && !s.is_handshaking());
        let calls = responder.0.load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(calls, usize::from(request));
        let expected = request.then(|| b"ocsp response".to_vec());
        assert_eq!(seen, Some(expected));
    }
}
