//! Experimental Merkle Tree certificates and trust anchor IDs through the
//! façade (hidden `opentls::experimental`, decisions.md §1.35), in memory:
//! landmark-relative and standalone certificates selected by the client's
//! trust anchor IDs, X.509 fallback, opt-in off; the same for client
//! certificates (`trust_anchors` in the `CertificateRequest`); the §5.6
//! retry (helper and blocking connect over loopback TCP), strict paths,
//! timestamped landmark groups and Exported Authenticators.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    missing_docs
)]

mod common;

use common::{Ca, HOST, p256, pump};
use formats_store::der::Time;
use formats_store::key::{KeySpec, PrivateKey};
use formats_store::signature::SignatureAlgorithm;
use opentls::experimental::mtc::{
    MerkleTreeCa, MerkleTreeTrust, TimestampedGroups, TrustAnchorCandidate,
};
use opentls::{
    Certificate, CertificateError, ClientAuth, ClientConfig, ClientConnection, ErrorKind, Identity,
    ServerConfig, ServerConnection, TlsStream,
};
use pki_x509::experimental::mtc::issue::{MtcCa, TbsTemplate};
use pki_x509::experimental::mtc::tai::TrustAnchorId;
use pki_x509::issue::CertBuilder;
use pki_x509::ocsp::OwnedExtension;
use std::net::{TcpListener, TcpStream};

const CA_ID: &str = "32473.1";

fn san(dns: &str) -> OwnedExtension {
    let mut v = vec![0x30, (dns.len() + 2) as u8, 0x82, dns.len() as u8];
    v.extend_from_slice(dns.as_bytes());
    OwnedExtension {
        oid: vec![0x55, 0x1D, 0x11],
        critical: false,
        value: v,
    }
}

/// Merkle Tree CA, its CA certificate, and the standalone and
/// landmark-relative identities of one entry for `HOST`.
struct Setup {
    ca: MtcCa,
    ca_cert: Certificate,
    standalone: Identity,
    landmark: Identity,
}

fn setup() -> Setup {
    let mut ca = MtcCa::new(
        TrustAnchorId::from_dotted(CA_ID).unwrap(),
        1,
        PrivateKey::generate(KeySpec::Ed25519).unwrap(),
        SignatureAlgorithm::Ed25519,
    )
    .unwrap();
    let now = Time::now().unwrap().unix();
    let key = p256();
    let p = ca
        .add(&TbsTemplate {
            subject: ca.ca_name().unwrap(),
            spki: key.public_key().to_der().unwrap(),
            not_before: Time::from_unix(now - 3600).unwrap(),
            not_after: Time::from_unix(now + 86_400).unwrap(),
            extensions: vec![san(HOST)],
        })
        .unwrap();
    ca.add(&TbsTemplate {
        subject: ca.ca_name().unwrap(),
        spki: p256().public_key().to_der().unwrap(),
        not_before: Time::from_unix(now - 3600).unwrap(),
        not_after: Time::from_unix(now + 86_400).unwrap(),
        extensions: vec![san("other.example")],
    })
    .unwrap();
    ca.checkpoint(u64::try_from(now).unwrap()).unwrap();
    ca.allocate_landmark(u64::MAX).unwrap();
    let pkcs8 = key.to_der().unwrap();
    let ident = |der: &[u8]| {
        Identity::from_pkcs8_der(
            &[Certificate::from_der(der.to_vec()).unwrap()],
            pkcs8.expose_secret(),
        )
        .unwrap()
    };
    let standalone = ident(ca.standalone_certificate(&p).unwrap().der());
    let landmark = ident(ca.landmark_certificate(&p).unwrap().der());
    // CA certificate (§5.5).
    let bc = OwnedExtension {
        oid: vec![0x55, 0x1D, 0x13],
        critical: true,
        value: vec![0x30, 0x03, 0x01, 0x01, 0xFF],
    };
    let ku = OwnedExtension {
        oid: vec![0x55, 0x1D, 0x0F],
        critical: true,
        value: vec![0x03, 0x02, 0x02, 0x04],
    };
    let mtc_ext = ca.ca_extension(1 << 48, (2u64 << 48) - 1).unwrap();
    let root_key = p256();
    let ca_cert = CertBuilder {
        serial: vec![1],
        issuer: ca.ca_name().unwrap(),
        subject: ca.ca_name().unwrap(),
        not_before: Time::from_unix(now - 3600).unwrap(),
        not_after: Time::from_unix(now + 86_400).unwrap(),
        spki: ca.cosigner_key().key.to_der().unwrap(),
        extensions: vec![bc, ku, mtc_ext],
        force_v1: false,
    }
    .sign(&root_key, None)
    .unwrap();
    Setup {
        ca,
        ca_cert: Certificate::from_der(ca_cert.der().to_vec()).unwrap(),
        standalone,
        landmark,
    }
}

impl Setup {
    /// Client-side CA, with landmark 1's subtrees trusted when `landmark`.
    fn trusted_ca(&self, landmark: bool) -> MerkleTreeCa {
        let mut c = MerkleTreeCa::from_ca_certificate(&self.ca_cert).unwrap();
        assert_eq!(c.ca_id(), CA_ID);
        if landmark {
            for (s, e) in self.ca.landmarks().subtrees(1).unwrap() {
                if s < e {
                    let st = self.ca.tree().subtree(s, e).unwrap();
                    c.trust_landmark_subtree(1, s, e, st.hash).unwrap();
                }
            }
        }
        c
    }

    fn server(&self, x509: &Ca, candidates: bool) -> ServerConfig {
        let b = ServerConfig::builder(x509.server());
        let b = if candidates {
            b.experimental_trust_anchor_candidates(vec![
                TrustAnchorCandidate::landmark_relative(&self.landmark, CA_ID, 1, 1).unwrap(),
                TrustAnchorCandidate::standalone(&self.standalone, CA_ID).unwrap(),
            ])
        } else {
            b
        };
        b.build().unwrap()
    }
}

fn client(x509: &Ca, trust: Option<MerkleTreeTrust>) -> ClientConfig {
    let b = ClientConfig::builder().trust_anchors(x509.anchors());
    match trust {
        Some(t) => b.experimental_merkle_tree_trust(t),
        None => b,
    }
    .build()
    .unwrap()
}

fn connect(cc: &ClientConfig, sc: &ServerConfig) -> (ClientConnection, ServerConnection) {
    let mut c = ClientConnection::new(cc, HOST).unwrap();
    let mut s = ServerConnection::new(sc);
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    (c, s)
}

#[test]
fn landmark_and_standalone_selection() {
    let x509 = Ca::new("X509 CA");
    let s = setup();
    let ca = s.trusted_ca(true);
    let group = ca.landmark_group_id(1, 1).unwrap();
    assert_eq!(group, "32473.1.2.1.1");
    let trust = MerkleTreeTrust::new()
        .with_ca(ca)
        .unwrap()
        .with_requested(&[&group])
        .unwrap();
    let (c, srv) = connect(&client(&x509, Some(trust)), &s.server(&x509, true));
    assert!(c.experimental_peer_is_merkle_tree_certificate());
    assert_eq!(
        srv.experimental_selected_trust_anchor().as_deref(),
        Some("32473.1.1.1.1")
    );
    assert_eq!(
        c.experimental_server_trust_anchors(),
        ["32473.1.1.1.1", CA_ID]
    );

    // CA ID only (default request): the standalone certificate.
    let trust = MerkleTreeTrust::new().with_ca(s.trusted_ca(false)).unwrap();
    let (c, srv) = connect(&client(&x509, Some(trust)), &s.server(&x509, true));
    assert!(c.experimental_peer_is_merkle_tree_certificate());
    assert_eq!(
        srv.experimental_selected_trust_anchor().as_deref(),
        Some(CA_ID)
    );
}

#[test]
fn fallback_and_opt_in_off() {
    let x509 = Ca::new("X509 CA");
    let s = setup();
    // Unknown requested ID: X.509 identity.
    let trust = MerkleTreeTrust::new()
        .with_ca(s.trusted_ca(false))
        .unwrap()
        .with_requested(&["32473.99"])
        .unwrap();
    let (c, srv) = connect(&client(&x509, Some(trust)), &s.server(&x509, true));
    assert!(!c.experimental_peer_is_merkle_tree_certificate());
    assert_eq!(srv.experimental_selected_trust_anchor(), None);
    assert!(!c.experimental_server_trust_anchors().is_empty());
    // Client without the opt-in.
    let (c, srv) = connect(&client(&x509, None), &s.server(&x509, true));
    assert!(!c.experimental_peer_is_merkle_tree_certificate());
    assert_eq!(srv.experimental_selected_trust_anchor(), None);
    assert!(c.experimental_server_trust_anchors().is_empty());
    // Server without the opt-in.
    let trust = MerkleTreeTrust::new().with_ca(s.trusted_ca(false)).unwrap();
    let (c, _) = connect(&client(&x509, Some(trust)), &s.server(&x509, false));
    assert!(!c.experimental_peer_is_merkle_tree_certificate());
    // Refusals.
    assert!(MerkleTreeTrust::new().with_requested(&["x"]).is_err());
    assert!(TrustAnchorCandidate::landmark_relative(&s.landmark, CA_ID, 0, 1).is_err());
    let x509_ca = Certificate::from_pem(x509.pem().as_bytes()).unwrap();
    assert!(MerkleTreeCa::from_ca_certificate(&x509_ca).is_err());
}

/// Client certificates: the server requests the CA ID in its
/// `CertificateRequest`, the client sends its standalone Merkle Tree
/// certificate; without a match, its X.509 identity.
#[test]
fn client_certificate_selection() {
    let x509 = Ca::new("X509 CA");
    let s = setup();
    let client_cfg = ClientConfig::builder()
        .trust_anchors(x509.anchors())
        .client_identity(x509.client())
        .experimental_client_trust_anchor_candidates(vec![
            TrustAnchorCandidate::standalone(&s.standalone, CA_ID).unwrap(),
        ])
        .build()
        .unwrap();
    let server_cfg = |requested: &[&str]| {
        let trust = MerkleTreeTrust::new().with_ca(s.trusted_ca(false)).unwrap();
        let trust = if requested.is_empty() {
            trust
        } else {
            trust.with_requested(requested).unwrap()
        };
        ServerConfig::builder(x509.server())
            .client_auth(ClientAuth::Required(x509.anchors()))
            .experimental_client_merkle_tree_trust(trust)
            .build()
            .unwrap()
    };
    let (c, srv) = connect(&client_cfg, &server_cfg(&[]));
    assert_eq!(
        c.experimental_selected_client_trust_anchor().as_deref(),
        Some(CA_ID)
    );
    assert!(srv.experimental_client_is_merkle_tree_certificate());
    // No match: the X.509 client identity.
    let (c, srv) = connect(&client_cfg, &server_cfg(&["32473.99"]));
    assert_eq!(c.experimental_selected_client_trust_anchor(), None);
    assert!(!srv.experimental_client_is_merkle_tree_certificate());
}

/// Group of the landmark the client claims without holding it.
fn unheld_landmark_client(x509: &Ca, s: &Setup) -> ClientConfig {
    let ca = s.trusted_ca(false);
    let group = ca.landmark_group_id(1, 1).unwrap();
    let trust = MerkleTreeTrust::new()
        .with_ca(ca)
        .unwrap()
        .with_requested(&[&group])
        .unwrap();
    client(x509, Some(trust))
}

#[test]
fn retry_helper() {
    let x509 = Ca::new("X509 CA");
    let s = setup();
    let cc = unheld_landmark_client(&x509, &s);
    let sc = s.server(&x509, true);
    let mut c = ClientConnection::new(&cc, HOST).unwrap();
    let mut srv = ServerConnection::new(&sc);
    let (rc, _) = pump(&mut c, &mut srv);
    // The landmark-relative certificate does not verify.
    assert!(rc.is_err());
    let retry = c.experimental_trust_anchor_retry(&cc).unwrap();
    let (c2, srv2) = connect(&retry, &sc);
    assert!(c2.experimental_peer_is_merkle_tree_certificate());
    assert_eq!(
        srv2.experimental_selected_trust_anchor().as_deref(),
        Some(CA_ID)
    );
    // At most once.
    assert!(c2.experimental_trust_anchor_retry(&retry).is_none());
    // Nothing to retry without trust anchor IDs.
    let (c3, _) = connect(&client(&x509, None), &sc);
    assert!(c3.experimental_trust_anchor_retry(&cc).is_none());
}

#[test]
fn blocking_connect_retries_once() {
    let x509 = Ca::new("X509 CA");
    let s = setup();
    let cc = unheld_landmark_client(&x509, &s);
    let sc = s.server(&x509, true);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let h = std::thread::spawn(move || {
        (0..2)
            .map(|_| {
                let (tcp, _) = listener.accept().unwrap();
                TlsStream::accept(&sc, tcp).map(|t| {
                    t.connection()
                        .as_server()
                        .unwrap()
                        .experimental_selected_trust_anchor()
                })
            })
            .collect::<Vec<_>>()
    });
    let mut opened = 0;
    let tls = TlsStream::experimental_connect_with_trust_anchor_retry(&cc, HOST, || {
        opened += 1;
        TcpStream::connect(("127.0.0.1", port))
    })
    .unwrap();
    assert_eq!(opened, 2);
    let c = tls.connection().as_client().unwrap();
    assert!(c.experimental_peer_is_merkle_tree_certificate());
    drop(tls);
    let results = h.join().unwrap();
    assert!(results[0].is_err());
    assert_eq!(results[1].as_ref().unwrap().as_deref(), Some(CA_ID));
}

#[test]
fn blocking_connect_without_retry() {
    // A name mismatch on a trusted CA's certificate is not retried.
    let x509 = Ca::new("X509 CA");
    let s = setup();
    let trust = MerkleTreeTrust::new().with_ca(s.trusted_ca(false)).unwrap();
    let cc = client(&x509, Some(trust));
    let sc = s.server(&x509, true);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let h = std::thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let _ = TlsStream::accept(&sc, tcp);
    });
    let mut opened = 0;
    let e = TlsStream::experimental_connect_with_trust_anchor_retry(&cc, "other.example", || {
        opened += 1;
        TcpStream::connect(("127.0.0.1", port))
    })
    .unwrap_err();
    assert_eq!(
        e.kind(),
        ErrorKind::Certificate(CertificateError::NameMismatch)
    );
    assert_eq!(opened, 1);
    h.join().unwrap();
}

#[test]
fn strict_paths_and_x509_candidates() {
    let x509 = Ca::new("X509 CA");
    let anchor = Certificate::from_pem(x509.pem().as_bytes()).unwrap();
    let trust = |strict| {
        MerkleTreeTrust::new()
            .with_x509_anchor("32473.50", &anchor)
            .unwrap()
            .with_strict_paths(strict)
    };
    let sc = ServerConfig::builder(x509.server())
        .experimental_trust_anchor_candidates(vec![
            TrustAnchorCandidate::x509(&x509.server(), "32473.50").unwrap(),
        ])
        .build()
        .unwrap();
    let (c, srv) = connect(&client(&x509, Some(trust(true))), &sc);
    assert!(c.experimental_trust_anchor_matched());
    assert!(!c.experimental_peer_is_merkle_tree_certificate());
    assert_eq!(
        srv.experimental_selected_trust_anchor().as_deref(),
        Some("32473.50")
    );
    // Refusals.
    assert!(trust(false).with_x509_anchor("32473.50", &anchor).is_err());
    assert!(
        MerkleTreeTrust::new()
            .with_x509_anchor("x", &anchor)
            .is_err()
    );
    assert!(TrustAnchorCandidate::x509(&x509.server(), "").is_err());
}

#[test]
fn timestamped_groups() {
    let x509 = Ca::new("X509 CA");
    let s = setup();
    let now = u64::try_from(Time::now().unwrap().unix()).unwrap();
    let groups = TimestampedGroups::new("32473.900", now - 10 * 3600, 3600).unwrap();
    assert!(TimestampedGroups::new("32473.900", 0, 0).is_err());
    let sc = ServerConfig::builder(x509.server())
        .experimental_trust_anchor_candidates(vec![
            TrustAnchorCandidate::landmark_relative(&s.landmark, CA_ID, 1, 1)
                .unwrap()
                .with_timestamped_landmark_group(&groups, 1, None, now - 3600, u64::MAX)
                .unwrap(),
            TrustAnchorCandidate::standalone(&s.standalone, CA_ID)
                .unwrap()
                .with_timestamped_standalone_groups(&groups, 1, None)
                .unwrap(),
        ])
        .build()
        .unwrap();
    let fresh = groups.relying_party_id(2, Some(now)).unwrap();
    assert_eq!(fresh, "32473.900.2.10");
    for (id, ca, expected) in [
        (fresh, s.trusted_ca(true), "32473.1.1.1.1"),
        (
            groups.relying_party_id(2, None).unwrap(),
            s.trusted_ca(false),
            CA_ID,
        ),
    ] {
        let trust = MerkleTreeTrust::new()
            .with_ca(ca)
            .unwrap()
            .with_requested(&[&id])
            .unwrap();
        let (c, srv) = connect(&client(&x509, Some(trust)), &sc);
        assert!(c.experimental_peer_is_merkle_tree_certificate());
        assert_eq!(
            srv.experimental_selected_trust_anchor().as_deref(),
            Some(expected)
        );
    }
    assert!(
        TrustAnchorCandidate::standalone(&s.standalone, CA_ID)
            .unwrap()
            .with_timestamped_standalone_groups(&groups, 3, Some(1))
            .is_err()
    );
    assert!(
        TrustAnchorCandidate::standalone(&s.standalone, CA_ID)
            .unwrap()
            .with_timestamped_landmark_group(&groups, 1, None, 5, 6)
            .is_err()
    );
}

#[test]
fn exported_authenticators() {
    let x509 = Ca::new("X509 CA");
    let s = setup();
    let trust = MerkleTreeTrust::new().with_ca(s.trusted_ca(false)).unwrap();
    let (mut c, mut srv) = connect(&client(&x509, Some(trust)), &s.server(&x509, true));
    // Client request carrying the CA ID; the server answers with its
    // standalone candidate, verified through the CA.
    let req = c.exported_authenticator_request(Some(HOST)).unwrap();
    let (auth, id) = srv
        .experimental_trust_anchor_authenticator(&req, None)
        .unwrap();
    assert_eq!(id.as_deref(), Some(CA_ID));
    let v = c
        .experimental_validate_trust_anchor_authenticator(Some(&req), &auth, HOST)
        .unwrap();
    assert!(v.trust_anchor_matched);
    assert!(v.merkle_tree_verified);
    // Wrong expected name.
    let req = c.exported_authenticator_request(None).unwrap();
    let (auth, _) = srv
        .experimental_trust_anchor_authenticator(&req, None)
        .unwrap();
    let e = c
        .experimental_validate_trust_anchor_authenticator(Some(&req), &auth, "other.example")
        .unwrap_err();
    assert_eq!(
        e.kind(),
        ErrorKind::Certificate(CertificateError::NameMismatch)
    );

    // Server request to a client holding a Merkle Tree candidate.
    let cc = ClientConfig::builder()
        .trust_anchors(x509.anchors())
        .experimental_client_trust_anchor_candidates(vec![
            TrustAnchorCandidate::standalone(&s.standalone, CA_ID).unwrap(),
        ])
        .build()
        .unwrap();
    let sc = ServerConfig::builder(x509.server())
        .experimental_client_merkle_tree_trust(
            MerkleTreeTrust::new().with_ca(s.trusted_ca(false)).unwrap(),
        )
        .build()
        .unwrap();
    let (mut c, mut srv) = connect(&cc, &sc);
    let req = srv.exported_authenticator_request(None).unwrap();
    let (auth, id) = c
        .experimental_trust_anchor_authenticator(&req, Some(&x509.client()))
        .unwrap();
    assert_eq!(id.as_deref(), Some(CA_ID));
    let v = srv
        .experimental_validate_trust_anchor_authenticator(&req, &auth)
        .unwrap();
    assert!(v.trust_anchor_matched && v.merkle_tree_verified);
}
