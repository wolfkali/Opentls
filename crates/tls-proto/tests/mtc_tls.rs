//! Experimental trust anchor IDs (`draft-ietf-tls-trust-anchor-ids-08`)
//! and Merkle Tree certificates (`draft-ietf-plants-merkle-tree-certs-09`
//! §8) in TLS 1.3, in memory: standalone and landmark-relative MTC
//! certificates selected by the client's trust anchor IDs, X.509 fallback,
//! unknown Merkle Tree CA, tampered inclusion proof, name mismatch, and
//! the opt-in being off on either side. Client certificates: MTC client
//! certificates selected by the `trust_anchors` of the server's
//! `CertificateRequest`, X.509 fallback, unknown CA, unverifiable proof,
//! `clientAuth` usage, opt-in off on either side.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

mod common;

use common::{Ca, Kind, key, pump};
use formats_store::der::Time;
use formats_store::signature::SignatureAlgorithm;
use pki_x509::X509;
use pki_x509::experimental::mtc::issue::{
    MtcCa, PendingCertificate, TbsTemplate, assemble_certificate,
};
use pki_x509::experimental::mtc::proof::MtcProof;
use pki_x509::experimental::mtc::tai::TrustAnchorId;
use pki_x509::experimental::mtc::verify::MtcTrustAnchor;
use pki_x509::name::{NameBuilder, StringMask};
use pki_x509::ocsp::OwnedExtension;
use std::sync::Arc;
use tls_proto::CertificateError;
use tls_proto::Error;
use tls_proto::alert::AlertDescription;
use tls_proto::client::ClientConnection;
use tls_proto::config::{ClientConfig, ServerConfig};
use tls_proto::server::ServerConnection;
use tls_proto::sign::{CertifiedKey, LocalSigningKey, SingleCert};
use tls_proto::trust_anchors::{MtcClientTrust, TrustAnchorCandidate};
use tls_proto::verify::WebPkiVerifier;

const HOST: &str = "serveur.example";
const LOG: u16 = 1;

fn dn(cn: &str) -> Vec<u8> {
    let mut b = NameBuilder::new(StringMask::default());
    let o = formats_store::oid::from_openssl_name("CN").unwrap();
    b.push(
        formats_store::oid::ObjectIdentifier::from_content(&o).unwrap(),
        cn,
        false,
    )
    .unwrap();
    b.to_der().unwrap()
}

/// `subjectAltName` with one DNS name.
fn san(dns: &str) -> OwnedExtension {
    let mut v = vec![0x30, (dns.len() + 2) as u8, 0x82, dns.len() as u8];
    v.extend_from_slice(dns.as_bytes());
    OwnedExtension {
        oid: vec![0x55, 0x1D, 0x11],
        critical: false,
        value: v,
    }
}

/// A Merkle Tree CA with `n` entries for `HOST` (one key each), a
/// checkpoint and one landmark covering them.
struct Mtc {
    ca: MtcCa,
    entries: Vec<(PendingCertificate, Arc<LocalSigningKey>)>,
}

fn mtc(id: &str, n: usize, host: &str) -> Mtc {
    mtc_with(id, n, vec![san(host)])
}

/// [`mtc`] with the end entities' extensions `extensions`.
fn mtc_with(id: &str, n: usize, extensions: Vec<OwnedExtension>) -> Mtc {
    let mut ca = MtcCa::new(
        TrustAnchorId::from_dotted(id).unwrap(),
        LOG,
        key(Kind::Ed25519),
        SignatureAlgorithm::Ed25519,
    )
    .unwrap();
    let now = Time::now().unwrap().unix();
    let entries = (0..n)
        .map(|_| {
            let k = key(Kind::P256);
            let p = ca
                .add(&TbsTemplate {
                    subject: dn("entity"),
                    spki: k.public_key().to_der().unwrap(),
                    not_before: Time::from_unix(now - 3600).unwrap(),
                    not_after: Time::from_unix(now + 86_400).unwrap(),
                    extensions: extensions.clone(),
                })
                .unwrap();
            (p, Arc::new(LocalSigningKey::new(k).unwrap()))
        })
        .collect();
    ca.checkpoint(u64::try_from(now).unwrap()).unwrap();
    assert_eq!(ca.allocate_landmark(u64::MAX).unwrap(), Some(1));
    Mtc { ca, entries }
}

impl Mtc {
    fn id(&self) -> TrustAnchorId {
        self.ca.ca_id().clone()
    }

    fn certified(&self, cert: &X509, i: usize) -> Arc<CertifiedKey> {
        let k: Arc<LocalSigningKey> = Arc::clone(&self.entries[i].1);
        Arc::new(CertifiedKey::new(vec![cert.der().to_vec()], k).unwrap())
    }

    fn standalone(&self, i: usize) -> X509 {
        self.ca.standalone_certificate(&self.entries[i].0).unwrap()
    }

    fn landmark(&self, i: usize) -> X509 {
        self.ca.landmark_certificate(&self.entries[i].0).unwrap()
    }

    /// Standalone candidate (ID `caID`, pattern `caID.2.{0-}.{0-}`).
    fn standalone_candidate(&self, i: usize) -> TrustAnchorCandidate {
        TrustAnchorCandidate::new(self.certified(&self.standalone(i), i), self.id())
            .with_pattern(self.id().standalone_group_pattern().unwrap())
    }

    /// Landmark-relative candidate (ID `{caID 1 N 1}`, pattern
    /// `caID.2.N.{1-}`).
    fn landmark_candidate(&self, i: usize) -> TrustAnchorCandidate {
        TrustAnchorCandidate::new(
            self.certified(&self.landmark(i), i),
            self.id().landmark_id(LOG, 1).unwrap(),
        )
        .with_pattern(self.id().landmark_group_pattern(LOG, 1).unwrap())
    }

    /// Relying party trusting the CA cosigner only (no landmark).
    fn anchor(&self) -> MtcTrustAnchor {
        MtcTrustAnchor::new(self.ca.cosigner_key()).unwrap()
    }

    /// Relying party that also trusts landmark 1, checked against a
    /// cosigned checkpoint (§7.4).
    fn anchor_with_landmark(&mut self) -> MtcTrustAnchor {
        let mut rp = self.anchor();
        let now = u64::try_from(Time::now().unwrap().unix()).unwrap();
        let (root, sig) = self.ca.checkpoint(now + 1).unwrap();
        let cp = rp
            .verify_checkpoint(LOG, root.end, &root.hash, &[sig])
            .unwrap();
        for (s, e) in self.ca.landmarks().subtrees(1).unwrap() {
            if s == e {
                continue;
            }
            let st = self.ca.tree().subtree(s, e).unwrap();
            let proof = self.ca.tree().consistency_proof(s, e, root.end).unwrap();
            rp.trust_subtree(&cp, st, &proof).unwrap();
        }
        rp
    }
}

/// Server: X.509 certificate from `x509` through the resolver, plus the
/// trust anchor candidates.
fn server(x509: &Ca, candidates: Vec<TrustAnchorCandidate>) -> ServerConfig {
    let base = ServerConfig::new(Arc::new(SingleCert(x509.certified(
        Kind::P256,
        &format!("DNS:{HOST}"),
        "serverAuth",
    ))));
    if candidates.is_empty() {
        base
    } else {
        base.with_trust_anchor_candidates(candidates).unwrap()
    }
}

/// Client trusting `x509` and, when given, the Merkle Tree CAs of `trust`.
fn client(x509: &Ca, trust: Option<MtcClientTrust>) -> ClientConfig {
    let c = ClientConfig::new(Arc::new(WebPkiVerifier::new(x509.store())));
    match trust {
        Some(t) => c.with_mtc_trust(t),
        None => c,
    }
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

fn refused(r: Result<(), Error>, alert: AlertDescription, error: CertificateError) {
    let e = r.unwrap_err();
    assert_eq!(e.alert(), Some(alert), "{e:?}");
    assert!(format!("{e:?}").contains(&format!("{error:?}")), "{e:?}");
}

#[test]
fn standalone_mtc_selected() {
    let x509 = Ca::new("X509 CA");
    let m = mtc("32473.1", 3, HOST);
    let trust = MtcClientTrust::new().with_anchor(m.anchor()).unwrap();
    let (c, s, rc, rs) = connect(
        client(&x509, Some(trust)),
        server(&x509, vec![m.standalone_candidate(1)]),
    );
    rc.unwrap();
    rs.unwrap();
    assert!(c.peer_is_merkle_tree_certificate());
    assert!(c.trust_anchor_matched());
    assert_eq!(c.peer_certificates(), [m.standalone(1).der().to_vec()]);
    assert_eq!(s.selected_trust_anchor(), Some(m.id().as_bytes()));
    assert_eq!(c.server_trust_anchors(), [m.id().as_bytes().to_vec()]);
    assert!(c.peer_signature_scheme().is_some());
}

#[test]
fn landmark_relative_mtc_selected() {
    let x509 = Ca::new("X509 CA");
    let mut m = mtc("32473.1", 5, HOST);
    let rp = m.anchor_with_landmark();
    let landmark_cert = m.landmark(2);
    let candidates = || vec![m.landmark_candidate(2), m.standalone_candidate(2)];

    // Landmark group {caID 2 1 1}: the landmark-relative certificate.
    let group = m.id().landmark_group_id(LOG, 1).unwrap();
    let trust = MtcClientTrust::new()
        .with_anchor(rp.clone())
        .unwrap()
        .with_requested(vec![group])
        .unwrap();
    let (c, s, rc, rs) = connect(client(&x509, Some(trust)), server(&x509, candidates()));
    rc.unwrap();
    rs.unwrap();
    assert!(c.peer_is_merkle_tree_certificate());
    assert_eq!(c.peer_certificates(), [landmark_cert.der().to_vec()]);
    let landmark_id = m.id().landmark_id(LOG, 1).unwrap();
    assert_eq!(s.selected_trust_anchor(), Some(landmark_id.as_bytes()));
    // §5.6: both IDs, in server preference order.
    assert_eq!(
        c.server_trust_anchors(),
        [landmark_id.as_bytes().to_vec(), m.id().as_bytes().to_vec()]
    );

    // A client that requests only the CA ID gets the standalone one.
    let trust = MtcClientTrust::new().with_anchor(rp).unwrap();
    let (c, s, rc, rs) = connect(client(&x509, Some(trust)), server(&x509, candidates()));
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.peer_certificates(), [m.standalone(2).der().to_vec()]);
    assert_eq!(s.selected_trust_anchor(), Some(m.id().as_bytes()));

    // A landmark group older than the certificate's landmark does not
    // contain it: group 0 selects the standalone certificate.
    let old = m.id().landmark_group_id(LOG, 0).unwrap();
    let trust = MtcClientTrust::new()
        .with_anchor(m.anchor())
        .unwrap()
        .with_requested(vec![old])
        .unwrap();
    let (c, _, rc, _) = connect(client(&x509, Some(trust)), server(&x509, candidates()));
    rc.unwrap();
    assert_eq!(c.peer_certificates(), [m.standalone(2).der().to_vec()]);
}

#[test]
fn landmark_relative_without_trusted_landmark_refused() {
    // The client claims landmark 1 but holds no trusted subtree: the
    // landmark-relative certificate has no cosignature, so it is refused.
    let x509 = Ca::new("X509 CA");
    let m = mtc("32473.1", 4, HOST);
    let trust = MtcClientTrust::new()
        .with_anchor(m.anchor())
        .unwrap()
        .with_requested(vec![m.id().landmark_group_id(LOG, 1).unwrap()])
        .unwrap();
    let (_, _, rc, rs) = connect(
        client(&x509, Some(trust)),
        server(&x509, vec![m.landmark_candidate(0)]),
    );
    refused(
        rc,
        AlertDescription::BadCertificate,
        CertificateError::Invalid,
    );
    assert_eq!(
        rs,
        Err(Error::AlertReceived(AlertDescription::BadCertificate))
    );
}

#[test]
fn fallback_to_x509() {
    let x509 = Ca::new("X509 CA");
    let m = mtc("32473.1", 2, HOST);
    // Nothing matches the requested ID: the resolver's X.509 chain is
    // sent, and the server lists its available IDs for recovery.
    let trust = MtcClientTrust::new()
        .with_anchor(m.anchor())
        .unwrap()
        .with_requested(vec![TrustAnchorId::from_dotted("32473.99").unwrap()])
        .unwrap();
    let (c, s, rc, rs) = connect(
        client(&x509, Some(trust)),
        server(&x509, vec![m.standalone_candidate(0)]),
    );
    rc.unwrap();
    rs.unwrap();
    assert!(!c.peer_is_merkle_tree_certificate());
    assert!(!c.trust_anchor_matched());
    assert_eq!(s.selected_trust_anchor(), None);
    assert_eq!(c.server_trust_anchors(), [m.id().as_bytes().to_vec()]);
    let peer = pki_x509::Certificate::parse(&c.peer_certificates()[0]).unwrap();
    assert_eq!(peer.issuer.raw, x509.cert.cert().unwrap().subject.raw);
}

#[test]
fn unknown_merkle_tree_ca() {
    // The client requests CA A's ID (e.g. a group it cannot fully vouch
    // for) but only trusts CA B: the MTC certificate from A is refused
    // with unknown_ca, and the server's list allows a retry.
    let x509 = Ca::new("X509 CA");
    let a = mtc("32473.1", 2, HOST);
    let b = mtc("32473.2", 2, HOST);
    let trust = MtcClientTrust::new()
        .with_anchor(b.anchor())
        .unwrap()
        .with_requested(vec![a.id()])
        .unwrap();
    let (c, _, rc, rs) = connect(
        client(&x509, Some(trust)),
        server(&x509, vec![a.standalone_candidate(0)]),
    );
    refused(
        rc,
        AlertDescription::UnknownCa,
        CertificateError::UnknownIssuer,
    );
    assert_eq!(rs, Err(Error::AlertReceived(AlertDescription::UnknownCa)));
    assert_eq!(c.server_trust_anchors(), [a.id().as_bytes().to_vec()]);
}

#[test]
fn tampered_inclusion_proof_refused() {
    let x509 = Ca::new("X509 CA");
    let m = mtc("32473.1", 4, HOST);
    let good = m.standalone(1);
    let cert = good.cert().unwrap();
    let mut proof = MtcProof::parse(cert.signature).unwrap();
    assert!(!proof.inclusion_proof.is_empty());
    proof.inclusion_proof[0] ^= 1;
    let bad = assemble_certificate(cert.tbs, &proof).unwrap();
    let candidate = TrustAnchorCandidate::new(m.certified(&bad, 1), m.id());
    let trust = MtcClientTrust::new().with_anchor(m.anchor()).unwrap();
    let (_, _, rc, rs) = connect(client(&x509, Some(trust)), server(&x509, vec![candidate]));
    refused(
        rc,
        AlertDescription::BadCertificate,
        CertificateError::Invalid,
    );
    assert_eq!(
        rs,
        Err(Error::AlertReceived(AlertDescription::BadCertificate))
    );
}

#[test]
fn mtc_name_mismatch_refused() {
    let x509 = Ca::new("X509 CA");
    let m = mtc("32473.1", 1, "other.example");
    let trust = MtcClientTrust::new().with_anchor(m.anchor()).unwrap();
    let (_, _, rc, _) = connect(
        client(&x509, Some(trust)),
        server(&x509, vec![m.standalone_candidate(0)]),
    );
    refused(
        rc,
        AlertDescription::BadCertificate,
        CertificateError::NameMismatch,
    );
}

#[test]
fn opt_in_off() {
    let x509 = Ca::new("X509 CA");
    let m = mtc("32473.1", 1, HOST);
    // Client without the opt-in: no trust_anchors sent (a server holding
    // candidates would otherwise answer in EncryptedExtensions, which this
    // client would refuse as unsolicited), X.509 served.
    let (c, s, rc, rs) = connect(
        client(&x509, None),
        server(&x509, vec![m.standalone_candidate(0)]),
    );
    rc.unwrap();
    rs.unwrap();
    assert_eq!(s.selected_trust_anchor(), None);
    assert!(c.server_trust_anchors().is_empty());
    assert!(!c.peer_is_merkle_tree_certificate());

    // Server without the opt-in: the extension is ignored, X.509 served,
    // nothing in EncryptedExtensions.
    let trust = MtcClientTrust::new().with_anchor(m.anchor()).unwrap();
    let (c, _, rc, rs) = connect(client(&x509, Some(trust)), server(&x509, Vec::new()));
    rc.unwrap();
    rs.unwrap();
    assert!(c.server_trust_anchors().is_empty());
    assert!(!c.trust_anchor_matched());

    // An MTC certificate reaching a client without the opt-in goes to the
    // X.509 verifier and is refused.
    let forced = ServerConfig::new(Arc::new(SingleCert(m.certified(&m.standalone(0), 0))));
    let (_, _, rc, _) = connect(client(&x509, None), forced);
    assert!(rc.is_err());

    // Configuration checks.
    assert!(
        server(&x509, Vec::new())
            .with_trust_anchor_candidates(Vec::new())
            .is_err()
    );
    assert!(
        MtcClientTrust::new()
            .with_anchor(m.anchor())
            .unwrap()
            .with_anchor(m.anchor())
            .is_err()
    );
}

#[test]
fn ignored_in_tls12() {
    use tls_proto::suites::ProtocolVersion;
    let x509 = Ca::new("X509 CA");
    let m = mtc("32473.1", 1, HOST);
    let trust = MtcClientTrust::new().with_anchor(m.anchor()).unwrap();
    let c = client(&x509, Some(trust))
        .with_protocol_versions(&[ProtocolVersion::Tls12])
        .unwrap();
    let s = server(&x509, vec![m.standalone_candidate(0)])
        .with_protocol_versions(&[ProtocolVersion::Tls12, ProtocolVersion::Tls13])
        .unwrap();
    let (c, s, rc, rs) = connect(c, s);
    rc.unwrap();
    rs.unwrap();
    assert!(!c.peer_is_merkle_tree_certificate());
    assert_eq!(s.selected_trust_anchor(), None);
}

// ---------------------------------------------------------------------------
// Client certificates: `trust_anchors` in the CertificateRequest
// ---------------------------------------------------------------------------

/// Server requiring a client certificate: X.509 through `x509`, Merkle
/// Tree CAs through `trust` when given.
fn server_auth(x509: &Ca, trust: Option<MtcClientTrust>) -> ServerConfig {
    let s = server(x509, Vec::new()).with_client_auth(Arc::new(WebPkiVerifier::new(x509.store())));
    match trust {
        Some(t) => s.with_client_mtc_trust(t),
        None => s,
    }
}

/// Client with an X.509 client certificate from `x509` and, when given,
/// the trust anchor candidates.
fn client_auth(x509: &Ca, candidates: Vec<TrustAnchorCandidate>) -> ClientConfig {
    let c = client(x509, None).with_client_auth(x509.certified(
        Kind::P256,
        "DNS:client.example",
        "clientAuth",
    ));
    if candidates.is_empty() {
        c
    } else {
        c.with_client_trust_anchor_candidates(candidates).unwrap()
    }
}

#[test]
fn client_mtc_selected() {
    let x509 = Ca::new("X509 CA");
    let m = mtc("32473.1", 3, "client.example");
    let trust = MtcClientTrust::new().with_anchor(m.anchor()).unwrap();
    let (c, s, rc, rs) = connect(
        client_auth(&x509, vec![m.standalone_candidate(1)]),
        server_auth(&x509, Some(trust)),
    );
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.selected_client_trust_anchor(), Some(m.id().as_bytes()));
    assert!(s.client_is_merkle_tree_certificate());
    assert!(s.client_trust_anchor_matched());
    assert_eq!(s.peer_certificates(), [m.standalone(1).der().to_vec()]);
    assert!(s.peer_signature_scheme().is_some());
    // The server side of the connection still used X.509.
    assert!(!c.peer_is_merkle_tree_certificate());
}

#[test]
fn client_landmark_relative_mtc_selected() {
    let x509 = Ca::new("X509 CA");
    let mut m = mtc("32473.1", 4, "client.example");
    let rp = m.anchor_with_landmark();
    let trust = MtcClientTrust::new()
        .with_anchor(rp)
        .unwrap()
        .with_requested(vec![m.id().landmark_group_id(LOG, 1).unwrap()])
        .unwrap();
    let (c, s, rc, rs) = connect(
        client_auth(
            &x509,
            vec![m.landmark_candidate(3), m.standalone_candidate(3)],
        ),
        server_auth(&x509, Some(trust)),
    );
    rc.unwrap();
    rs.unwrap();
    let landmark_id = m.id().landmark_id(LOG, 1).unwrap();
    assert_eq!(
        c.selected_client_trust_anchor(),
        Some(landmark_id.as_bytes())
    );
    assert_eq!(s.peer_certificates(), [m.landmark(3).der().to_vec()]);
    assert!(s.client_is_merkle_tree_certificate());
}

#[test]
fn client_falls_back_to_x509() {
    let x509 = Ca::new("X509 CA");
    let m = mtc("32473.1", 2, "client.example");
    // The server requests another ID: the ordinary X.509 client
    // certificate is sent and verified by the client verifier.
    let trust = MtcClientTrust::new()
        .with_anchor(m.anchor())
        .unwrap()
        .with_requested(vec![TrustAnchorId::from_dotted("32473.99").unwrap()])
        .unwrap();
    let (c, s, rc, rs) = connect(
        client_auth(&x509, vec![m.standalone_candidate(0)]),
        server_auth(&x509, Some(trust)),
    );
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.selected_client_trust_anchor(), None);
    assert!(!s.client_is_merkle_tree_certificate());
    assert!(!s.client_trust_anchor_matched());
    let peer = pki_x509::Certificate::parse(&s.peer_certificates()[0]).unwrap();
    assert_eq!(peer.issuer.raw, x509.cert.cert().unwrap().subject.raw);
}

#[test]
fn client_trust_anchors_off_on_either_side() {
    let x509 = Ca::new("X509 CA");
    let m = mtc("32473.1", 2, "client.example");
    // Server without client MTC trust: no extension in the request, the
    // client's X.509 certificate is sent.
    let (c, s, rc, rs) = connect(
        client_auth(&x509, vec![m.standalone_candidate(0)]),
        server_auth(&x509, None),
    );
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.selected_client_trust_anchor(), None);
    assert!(!s.client_is_merkle_tree_certificate());
    // Client without candidates: the extension is ignored.
    let trust = MtcClientTrust::new().with_anchor(m.anchor()).unwrap();
    let (c, s, rc, rs) = connect(
        client_auth(&x509, Vec::new()),
        server_auth(&x509, Some(trust)),
    );
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.selected_client_trust_anchor(), None);
    assert!(!s.client_trust_anchor_matched());
}

#[test]
fn client_mtc_unknown_ca_refused() {
    let x509 = Ca::new("X509 CA");
    let m = mtc("32473.1", 2, "client.example");
    let other = mtc("32473.2", 1, "client.example");
    // The server requests m's ID but trusts only the other CA.
    let trust = MtcClientTrust::new()
        .with_anchor(other.anchor())
        .unwrap()
        .with_requested(vec![m.id()])
        .unwrap();
    let (_, _, _, rs) = connect(
        client_auth(&x509, vec![m.standalone_candidate(0)]),
        server_auth(&x509, Some(trust)),
    );
    refused(
        rs,
        AlertDescription::UnknownCa,
        CertificateError::UnknownIssuer,
    );
}

#[test]
fn client_mtc_unverifiable_refused() {
    // Landmark-relative client certificate, server holding no trusted
    // subtree: no cosignature to check, refused.
    let x509 = Ca::new("X509 CA");
    let m = mtc("32473.1", 2, "client.example");
    let trust = MtcClientTrust::new()
        .with_anchor(m.anchor())
        .unwrap()
        .with_requested(vec![m.id().landmark_group_id(LOG, 1).unwrap()])
        .unwrap();
    let (_, _, _, rs) = connect(
        client_auth(&x509, vec![m.landmark_candidate(0)]),
        server_auth(&x509, Some(trust)),
    );
    refused(
        rs,
        AlertDescription::BadCertificate,
        CertificateError::Invalid,
    );
}

#[test]
fn client_mtc_wrong_usage_refused() {
    // extendedKeyUsage = serverAuth only: not a client certificate.
    let eku = OwnedExtension {
        oid: vec![0x55, 0x1D, 0x25],
        critical: false,
        value: vec![
            0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01,
        ],
    };
    let x509 = Ca::new("X509 CA");
    let m = mtc_with("32473.1", 1, vec![san("client.example"), eku]);
    let trust = MtcClientTrust::new().with_anchor(m.anchor()).unwrap();
    let (_, _, _, rs) = connect(
        client_auth(&x509, vec![m.standalone_candidate(0)]),
        server_auth(&x509, Some(trust)),
    );
    refused(
        rs,
        AlertDescription::UnsupportedCertificate,
        CertificateError::BadUsage,
    );
}
