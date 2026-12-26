//! Experimental trust anchor IDs (`draft-ietf-tls-trust-anchor-ids-08`)
//! and Merkle Tree certificates (`draft-ietf-plants-merkle-tree-certs-09`
//! §8) in TLS 1.3, in memory: standalone and landmark-relative MTC
//! certificates selected by the client's trust anchor IDs, X.509 fallback,
//! unknown Merkle Tree CA, tampered inclusion proof, name mismatch, and
//! the opt-in being off on either side. Client certificates: MTC client
//! certificates selected by the `trust_anchors` of the server's
//! `CertificateRequest`, X.509 fallback, unknown CA, unverifiable proof,
//! `clientAuth` usage, opt-in off on either side. After the handshake:
//! `trust_anchors` in post-handshake `CertificateRequest`s and Exported
//! Authenticator requests; strict certification paths (§5.5); the §5.6
//! retry; timestamped landmark groups (MTC draft-09 §8.2.2).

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

// ---------------------------------------------------------------------------
// Post-handshake CertificateRequest
// ---------------------------------------------------------------------------

/// Established connection whose client offers post-handshake
/// authentication with an X.509 client identity and `candidates`.
fn pha_connect(
    x509: &Ca,
    candidates: Vec<TrustAnchorCandidate>,
    trust: Option<MtcClientTrust>,
) -> (ClientConnection, ServerConnection) {
    let c = client_auth(x509, candidates).with_post_handshake_auth();
    let s = match trust {
        Some(t) => server(x509, Vec::new()).with_client_mtc_trust(t),
        None => server(x509, Vec::new()),
    };
    let (c, s, rc, rs) = connect(c, s);
    rc.unwrap();
    rs.unwrap();
    (c, s)
}

fn x509_verifier(x509: &Ca) -> Arc<dyn tls_proto::verify::ClientCertVerifier> {
    Arc::new(WebPkiVerifier::new(x509.store()))
}

#[test]
fn pha_client_mtc_selected() {
    let x509 = Ca::new("X509 CA");
    let m = mtc("32473.1", 2, "client.example");
    let trust = MtcClientTrust::new().with_anchor(m.anchor()).unwrap();
    let (mut c, mut s) = pha_connect(&x509, vec![m.standalone_candidate(1)], Some(trust));
    assert!(s.peer_certificates().is_empty());
    s.request_client_auth(x509_verifier(&x509), &[]).unwrap();
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(s.post_handshake_auth_answers(), 1);
    assert_eq!(c.selected_client_trust_anchor(), Some(m.id().as_bytes()));
    assert!(s.client_is_merkle_tree_certificate());
    assert!(s.client_trust_anchor_matched());
    assert_eq!(s.peer_certificates(), [m.standalone(1).der().to_vec()]);
    assert!(s.peer_signature_scheme().is_some());
}

#[test]
fn pha_client_falls_back_to_x509() {
    let x509 = Ca::new("X509 CA");
    let m = mtc("32473.1", 1, "client.example");
    // Requested ID the candidate does not match: ordinary identity.
    let trust = MtcClientTrust::new()
        .with_anchor(m.anchor())
        .unwrap()
        .with_requested(vec![TrustAnchorId::from_dotted("32473.99").unwrap()])
        .unwrap();
    let (mut c, mut s) = pha_connect(&x509, vec![m.standalone_candidate(0)], Some(trust));
    s.request_client_auth(x509_verifier(&x509), &[]).unwrap();
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.selected_client_trust_anchor(), None);
    assert!(!s.client_is_merkle_tree_certificate());
    assert!(!s.client_trust_anchor_matched());
    let peer = pki_x509::Certificate::parse(&s.peer_certificates()[0]).unwrap();
    assert_eq!(peer.issuer.raw, x509.cert.cert().unwrap().subject.raw);

    // Client without candidates: the extension is ignored, X.509 sent.
    let m2 = mtc("32473.1", 1, "client.example");
    let trust = MtcClientTrust::new().with_anchor(m2.anchor()).unwrap();
    let (mut c, mut s) = pha_connect(&x509, Vec::new(), Some(trust));
    s.request_client_auth(x509_verifier(&x509), &[]).unwrap();
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert!(!s.client_is_merkle_tree_certificate());
    assert_eq!(s.peer_certificates().len(), 1);
}

#[test]
fn pha_client_mtc_unknown_ca_refused() {
    let x509 = Ca::new("X509 CA");
    let m = mtc("32473.1", 1, "client.example");
    let other = mtc("32473.2", 1, "client.example");
    // The server requests the right ID but only trusts another CA.
    let trust = MtcClientTrust::new()
        .with_anchor(other.anchor())
        .unwrap()
        .with_requested(vec![m.id()])
        .unwrap();
    let (mut c, mut s) = pha_connect(&x509, vec![m.standalone_candidate(0)], Some(trust));
    s.request_client_auth(x509_verifier(&x509), &[]).unwrap();
    let (_, rs) = pump(&mut c, &mut s);
    refused(
        rs,
        AlertDescription::UnknownCa,
        CertificateError::UnknownIssuer,
    );
    assert!(s.peer_certificates().is_empty());
}

// ---------------------------------------------------------------------------
// Strict certification paths (trust-anchor-ids-08 §5.5)
// ---------------------------------------------------------------------------

/// Candidate: an X.509 end entity of `issuer` for `san` with `extra`
/// certificates after it, announced under trust anchor ID `id`.
fn x509_candidate(
    issuer: &Ca,
    id: &TrustAnchorId,
    san: &str,
    eku: &str,
    extra: &[&Ca],
) -> TrustAnchorCandidate {
    let (cert, key) = issuer.issue(Kind::P256, san, eku, (-60, 86_400));
    let mut chain = vec![cert.der().to_vec()];
    chain.extend(extra.iter().map(|c| c.cert.der().to_vec()));
    let k: Arc<LocalSigningKey> = Arc::new(LocalSigningKey::new(key).unwrap());
    TrustAnchorCandidate::new(Arc::new(CertifiedKey::new(chain, k).unwrap()), id.clone())
}

/// Client trusting `roots` (X.509), naming `named` by `id`, strict or not.
fn strict_client(roots: &[&Ca], named: &Ca, id: &TrustAnchorId, strict: bool) -> ClientConfig {
    let mut store = pki_x509::verify::TrustStore::new();
    for r in roots {
        store.add(r.cert.clone());
    }
    let trust = MtcClientTrust::new()
        .with_x509_anchor(id.clone(), named.cert.der())
        .unwrap()
        .with_strict_paths(strict);
    assert!(trust.strict_paths() == strict);
    ClientConfig::new(Arc::new(WebPkiVerifier::new(store))).with_mtc_trust(trust)
}

#[test]
fn strict_path_accepted() {
    let a = Ca::new("Root A");
    let id = TrustAnchorId::from_dotted("32473.50").unwrap();
    let cand = x509_candidate(&a, &id, &format!("DNS:{HOST}"), "serverAuth", &[]);
    let (c, s, rc, rs) = connect(strict_client(&[&a], &a, &id, true), server(&a, vec![cand]));
    rc.unwrap();
    rs.unwrap();
    assert!(c.trust_anchor_matched());
    assert!(!c.peer_is_merkle_tree_certificate());
    assert_eq!(s.selected_trust_anchor(), Some(id.as_bytes()));
}

#[test]
fn strict_path_refuses_extraneous_certificates() {
    let a = Ca::new("Root A");
    let other = Ca::new("Unrelated");
    let id = TrustAnchorId::from_dotted("32473.50").unwrap();
    let cand = || x509_candidate(&a, &id, &format!("DNS:{HOST}"), "serverAuth", &[&other]);
    // Path building ignores the extra certificate.
    let (c, _, rc, rs) = connect(
        strict_client(&[&a], &a, &id, false),
        server(&a, vec![cand()]),
    );
    rc.unwrap();
    rs.unwrap();
    assert!(c.trust_anchor_matched());
    // The strict option does not.
    let (_, _, rc, _) = connect(
        strict_client(&[&a], &a, &id, true),
        server(&a, vec![cand()]),
    );
    refused(
        rc,
        AlertDescription::BadCertificate,
        CertificateError::Invalid,
    );
}

#[test]
fn strict_path_refuses_another_anchor() {
    // The server announces A's ID with a path to B, which the client also
    // trusts: accepted by path building, refused by the strict option.
    let a = Ca::new("Root A");
    let b = Ca::new("Root B");
    let id = TrustAnchorId::from_dotted("32473.50").unwrap();
    let cand = || x509_candidate(&b, &id, &format!("DNS:{HOST}"), "serverAuth", &[]);
    let (_, _, rc, rs) = connect(
        strict_client(&[&a, &b], &a, &id, false),
        server(&a, vec![cand()]),
    );
    rc.unwrap();
    rs.unwrap();
    let (_, _, rc, _) = connect(
        strict_client(&[&a, &b], &a, &id, true),
        server(&a, vec![cand()]),
    );
    refused(
        rc,
        AlertDescription::UnknownCa,
        CertificateError::UnknownIssuer,
    );
    // A server that does not mark the path (no match) is not affected.
    let other_id = TrustAnchorId::from_dotted("32473.51").unwrap();
    let cand = x509_candidate(&b, &other_id, &format!("DNS:{HOST}"), "serverAuth", &[]);
    let s = ServerConfig::new(Arc::new(SingleCert(b.certified(
        Kind::P256,
        &format!("DNS:{HOST}"),
        "serverAuth",
    ))))
    .with_trust_anchor_candidates(vec![cand])
    .unwrap();
    let (c, _, rc, rs) = connect(strict_client(&[&a, &b], &a, &id, true), s);
    rc.unwrap();
    rs.unwrap();
    assert!(!c.trust_anchor_matched());
}

#[test]
fn strict_client_certificate_paths() {
    let x509 = Ca::new("X509 CA");
    let other = Ca::new("Unrelated");
    let id = TrustAnchorId::from_dotted("32473.60").unwrap();
    let trust = |strict| {
        MtcClientTrust::new()
            .with_x509_anchor(id.clone(), x509.cert.der())
            .unwrap()
            .with_strict_paths(strict)
    };
    let cand =
        |extra: &[&Ca]| x509_candidate(&x509, &id, "DNS:client.example", "clientAuth", extra);
    // In the handshake.
    let (_, s, rc, rs) = connect(
        client_auth(&x509, vec![cand(&[])]),
        server_auth(&x509, Some(trust(true))),
    );
    rc.unwrap();
    rs.unwrap();
    assert!(s.client_trust_anchor_matched());
    let (_, _, _, rs) = connect(
        client_auth(&x509, vec![cand(&[&other])]),
        server_auth(&x509, Some(trust(true))),
    );
    refused(
        rs,
        AlertDescription::BadCertificate,
        CertificateError::Invalid,
    );
    // After the handshake.
    let (mut c, mut s) = pha_connect(&x509, vec![cand(&[&other])], Some(trust(true)));
    s.request_client_auth(x509_verifier(&x509), &[]).unwrap();
    let (_, rs) = pump(&mut c, &mut s);
    refused(
        rs,
        AlertDescription::BadCertificate,
        CertificateError::Invalid,
    );
    let (mut c, mut s) = pha_connect(&x509, vec![cand(&[&other])], Some(trust(false)));
    s.request_client_auth(x509_verifier(&x509), &[]).unwrap();
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert!(s.client_trust_anchor_matched());
    assert!(!s.client_is_merkle_tree_certificate());
}

#[test]
fn x509_anchor_configuration() {
    let a = Ca::new("Root A");
    let m = mtc("32473.1", 1, HOST);
    let id = TrustAnchorId::from_dotted("32473.50").unwrap();
    let t = MtcClientTrust::new()
        .with_anchor(m.anchor())
        .unwrap()
        .with_x509_anchor(id.clone(), a.cert.der())
        .unwrap();
    // Requested by default after the CA IDs.
    assert_eq!(t.requested(), [m.id().as_bytes(), id.as_bytes()]);
    assert!(t.trusts_id(id.as_bytes()));
    // Same ID twice, the CA's ID, unreadable certificate.
    assert!(
        t.clone()
            .with_x509_anchor(id.clone(), a.cert.der())
            .is_err()
    );
    assert!(t.clone().with_x509_anchor(m.id(), a.cert.der()).is_err());
    assert!(MtcClientTrust::new().with_x509_anchor(id, b"junk").is_err());
}

// ---------------------------------------------------------------------------
// Recovery (trust-anchor-ids-08 §5.6)
// ---------------------------------------------------------------------------

#[test]
fn retry_after_unheld_landmark() {
    // The client claims landmark 1 without holding it: the landmark-relative
    // certificate fails, the retry requests the CA ID alone and gets the
    // standalone certificate.
    let x509 = Ca::new("X509 CA");
    let m = mtc("32473.1", 3, HOST);
    let candidates = || vec![m.landmark_candidate(2), m.standalone_candidate(2)];
    let trust = MtcClientTrust::new()
        .with_anchor(m.anchor())
        .unwrap()
        .with_requested(vec![m.id().landmark_group_id(LOG, 1).unwrap()])
        .unwrap();
    // The landmark ID is trusted (covered by the requested group).
    assert!(trust.trusts_id(m.id().landmark_id(LOG, 1).unwrap().as_bytes()));
    assert!(!trust.trusts_id(m.id().landmark_id(LOG, 2).unwrap().as_bytes()));
    assert!(!trust.trusts_id(m.id().landmark_id(LOG + 1, 1).unwrap().as_bytes()));
    let (c, _, rc, _) = connect(client(&x509, Some(trust)), server(&x509, candidates()));
    assert!(rc.is_err());
    let retry = c.trust_anchor_retry().unwrap();
    assert!(retry.is_retry());
    assert_eq!(retry.requested(), [m.id().as_bytes()]);
    let config = c.trust_anchor_retry_config().unwrap();
    let (c2, s2, rc, rs) = connect(config, server(&x509, candidates()));
    rc.unwrap();
    rs.unwrap();
    assert!(c2.peer_is_merkle_tree_certificate());
    assert_eq!(s2.selected_trust_anchor(), Some(m.id().as_bytes()));
    // At most one retry.
    assert!(c2.trust_anchor_retry().is_none());
}

#[test]
fn retry_after_untrusted_fallback() {
    // The client requests an ID the server lacks; the X.509 fallback comes
    // from a CA it does not trust. The server's list names the Merkle Tree
    // CA, which the client trusts: the retry gets the MTC certificate.
    let trusted = Ca::new("Trusted X509");
    let untrusted = Ca::new("Untrusted X509");
    let m = mtc("32473.1", 1, HOST);
    let trust = MtcClientTrust::new()
        .with_anchor(m.anchor())
        .unwrap()
        .with_requested(vec![TrustAnchorId::from_dotted("32473.99").unwrap()])
        .unwrap();
    let (c, _, rc, _) = connect(
        client(&trusted, Some(trust)),
        server(&untrusted, vec![m.standalone_candidate(0)]),
    );
    refused(
        rc,
        AlertDescription::UnknownCa,
        CertificateError::UnknownIssuer,
    );
    assert_eq!(c.server_trust_anchors(), [m.id().as_bytes().to_vec()]);
    let (c2, _, rc, rs) = connect(
        c.trust_anchor_retry_config().unwrap(),
        server(&untrusted, vec![m.standalone_candidate(0)]),
    );
    rc.unwrap();
    rs.unwrap();
    assert!(c2.peer_is_merkle_tree_certificate());
}

#[test]
fn no_retry_to_a_refused_ca() {
    // Name mismatch on a certificate of a trusted CA: §5.6 forbids
    // retrying with that CA's ID, and it is the only one offered.
    let x509 = Ca::new("X509 CA");
    let m = mtc("32473.1", 1, "other.example");
    let trust = MtcClientTrust::new().with_anchor(m.anchor()).unwrap();
    let (c, _, rc, _) = connect(
        client(&x509, Some(trust.clone())),
        server(&x509, vec![m.standalone_candidate(0)]),
    );
    assert!(rc.is_err());
    assert!(c.trust_anchor_retry().is_none());
    // An unknown ID in the server's list is never selected either.
    assert!(
        trust
            .retry(
                &[TrustAnchorId::from_dotted("32473.77")
                    .unwrap()
                    .as_bytes()
                    .to_vec()],
                &[]
            )
            .is_none()
    );
    // Without trust anchor IDs configured: nothing.
    let (c, _, _, _) = connect(client(&x509, None), server(&x509, Vec::new()));
    assert!(c.trust_anchor_retry().is_none());
}

// ---------------------------------------------------------------------------
// Timestamped landmark groups (MTC draft-09 §8.2.2)
// ---------------------------------------------------------------------------

#[test]
fn timestamped_landmark_groups_select() {
    use pki_x509::experimental::mtc::tai::TimestampedLandmarkGroups;
    let x509 = Ca::new("X509 CA");
    let mut m = mtc("32473.1", 2, HOST);
    let rp = m.anchor_with_landmark();
    let now = u64::try_from(Time::now().unwrap().unix()).unwrap();
    let groups = TimestampedLandmarkGroups::new(
        TrustAnchorId::from_dotted("32473.900").unwrap(),
        now - 10 * 3600,
        3600,
    )
    .unwrap();
    // The CA joined in version 3; its landmark 1 became active an hour
    // ago and never expires.
    let [sa, sa_t] = groups.standalone_patterns(3, None).unwrap();
    let standalone = TrustAnchorCandidate::new(m.certified(&m.standalone(1), 1), m.id())
        .with_pattern(sa)
        .with_pattern(sa_t);
    let lp = groups
        .landmark_pattern(3, None, now - 3600, u64::MAX)
        .unwrap();
    let landmark = TrustAnchorCandidate::new(
        m.certified(&m.landmark(1), 1),
        m.id().landmark_id(LOG, 1).unwrap(),
    )
    .with_pattern(lp);
    let candidates = || vec![landmark.clone(), standalone.clone()];

    // Up to date: base.4.10 → the landmark-relative certificate.
    let fresh = groups.relying_party_id(4, Some(now)).unwrap();
    let trust = MtcClientTrust::new()
        .with_anchor(rp.clone())
        .unwrap()
        .with_requested(vec![fresh])
        .unwrap();
    let (c, s, rc, rs) = connect(client(&x509, Some(trust)), server(&x509, candidates()));
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.peer_certificates(), [m.landmark(1).der().to_vec()]);
    assert_eq!(
        s.selected_trust_anchor(),
        Some(m.id().landmark_id(LOG, 1).unwrap().as_bytes())
    );

    // Landmark information older than the landmark (tick 7): standalone.
    let stale = groups.relying_party_id(4, Some(now - 3 * 3600)).unwrap();
    let trust = MtcClientTrust::new()
        .with_anchor(rp.clone())
        .unwrap()
        .with_requested(vec![stale])
        .unwrap();
    let (c, s, rc, rs) = connect(client(&x509, Some(trust)), server(&x509, candidates()));
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.peer_certificates(), [m.standalone(1).der().to_vec()]);
    assert_eq!(s.selected_trust_anchor(), Some(m.id().as_bytes()));

    // No landmark state (base.V) → standalone; a version before the CA
    // joined → X.509 fallback.
    for (id, mtc_expected) in [
        (groups.relying_party_id(5, None).unwrap(), true),
        (groups.relying_party_id(2, Some(now)).unwrap(), false),
    ] {
        let trust = MtcClientTrust::new()
            .with_anchor(rp.clone())
            .unwrap()
            .with_requested(vec![id])
            .unwrap();
        let (c, _, rc, rs) = connect(client(&x509, Some(trust)), server(&x509, candidates()));
        rc.unwrap();
        rs.unwrap();
        assert_eq!(c.peer_is_merkle_tree_certificate(), mtc_expected);
        if mtc_expected {
            assert_eq!(c.peer_certificates(), [m.standalone(1).der().to_vec()]);
        }
    }
}

// ---------------------------------------------------------------------------
// Exported Authenticators (RFC 9261)
// ---------------------------------------------------------------------------

#[test]
fn exported_authenticator_client_mtc() {
    use tls_proto::exported_auth::{AuthenticatorRequest, ValidatedAuthenticator};
    let x509 = Ca::new("X509 CA");
    let m = mtc("32473.1", 2, "client.example");
    let trust = MtcClientTrust::new().with_anchor(m.anchor()).unwrap();
    let c = client(&x509, None)
        .with_client_trust_anchor_candidates(vec![m.standalone_candidate(1)])
        .unwrap();
    let s = server(&x509, Vec::new()).with_client_mtc_trust(trust);
    let (mut c, mut s, rc, rs) = connect(c, s);
    rc.unwrap();
    rs.unwrap();
    let req = s.exported_authenticator_request(&[]).unwrap();
    assert_eq!(
        AuthenticatorRequest::parse(&req).unwrap().trust_anchors(),
        Some(&[m.id().as_bytes().to_vec()][..])
    );
    let (auth, id) = c.trust_anchor_exported_authenticator(&req, None).unwrap();
    assert_eq!(id.as_deref(), Some(m.id().as_bytes()));
    let v = s.validate_exported_authenticator(&req, &auth).unwrap();
    assert!(matches!(
        &v,
        ValidatedAuthenticator::Certificate { trust_anchor_matched: true, chain, .. }
            if *chain == [m.standalone(1).der().to_vec()]
    ));
    assert!(s.verify_authenticator_trust_anchors(&v).unwrap());
}

#[test]
fn exported_authenticator_server_mtc() {
    use tls_proto::exported_auth::ValidatedAuthenticator;
    let x509 = Ca::new("X509 CA");
    let m = mtc("32473.1", 2, HOST);
    let other = mtc("32473.2", 1, HOST);
    let trust = MtcClientTrust::new().with_anchor(m.anchor()).unwrap();
    let (mut c, mut s, rc, rs) = connect(
        client(&x509, Some(trust)),
        server(
            &x509,
            vec![other.standalone_candidate(0), m.standalone_candidate(0)],
        ),
    );
    rc.unwrap();
    rs.unwrap();
    // The handshake already used the matching MTC certificate; the
    // authenticator does the same for another request.
    let req = c.exported_authenticator_request(Some(HOST)).unwrap();
    let (auth, id) = s.trust_anchor_exported_authenticator(&req, None).unwrap();
    assert_eq!(id.as_deref(), Some(m.id().as_bytes()));
    let v = c
        .validate_exported_authenticator(Some(&req), &auth)
        .unwrap();
    assert!(c.verify_authenticator_trust_anchors(&v, HOST).unwrap());
    // Wrong name for the same authenticator: refused.
    refused(
        c.verify_authenticator_trust_anchors(&v, "autre.example")
            .map(|_| ()),
        AlertDescription::BadCertificate,
        CertificateError::NameMismatch,
    );
    // No matching candidate: the fallback, not marked, left to X.509.
    let trust = MtcClientTrust::new()
        .with_anchor(m.anchor())
        .unwrap()
        .with_requested(vec![TrustAnchorId::from_dotted("32473.99").unwrap()])
        .unwrap();
    let (mut c, mut s, rc, rs) = connect(
        client(&x509, Some(trust)),
        server(&x509, vec![m.standalone_candidate(0)]),
    );
    rc.unwrap();
    rs.unwrap();
    let req = c.exported_authenticator_request(None).unwrap();
    let fallback = x509.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let (auth, id) = s
        .trust_anchor_exported_authenticator(&req, Some(&fallback))
        .unwrap();
    assert_eq!(id, None);
    let v = c
        .validate_exported_authenticator(Some(&req), &auth)
        .unwrap();
    assert!(matches!(
        &v,
        ValidatedAuthenticator::Certificate {
            trust_anchor_matched: false,
            ..
        }
    ));
    assert!(!c.verify_authenticator_trust_anchors(&v, HOST).unwrap());
}

#[test]
fn exported_authenticator_unknown_ca_and_strict_path() {
    use tls_proto::exported_auth::ValidatedAuthenticator;
    let x509 = Ca::new("X509 CA");
    let unrelated = Ca::new("Unrelated");
    let m = mtc("32473.1", 1, "client.example");
    let other = mtc("32473.2", 1, "client.example");
    let id = TrustAnchorId::from_dotted("32473.60").unwrap();
    // The server requests m's ID and an X.509 anchor ID, trusts only
    // `other` as Merkle Tree CA, and wants strict paths.
    let trust = MtcClientTrust::new()
        .with_anchor(other.anchor())
        .unwrap()
        .with_x509_anchor(id.clone(), x509.cert.der())
        .unwrap()
        .with_requested(vec![m.id(), id.clone()])
        .unwrap()
        .with_strict_paths(true);
    let s = server(&x509, Vec::new()).with_client_mtc_trust(trust);

    // MTC end entity from an unknown CA.
    let c = client(&x509, None)
        .with_client_trust_anchor_candidates(vec![m.standalone_candidate(0)])
        .unwrap();
    let (mut c, mut s1, rc, rs) = connect(c, s.clone());
    rc.unwrap();
    rs.unwrap();
    let req = s1.exported_authenticator_request(&[]).unwrap();
    let (auth, _) = c.trust_anchor_exported_authenticator(&req, None).unwrap();
    let v = s1.validate_exported_authenticator(&req, &auth).unwrap();
    refused(
        s1.verify_authenticator_trust_anchors(&v).map(|_| ()),
        AlertDescription::UnknownCa,
        CertificateError::UnknownIssuer,
    );

    // Marked X.509 path with an extraneous certificate: strict refusal;
    // the same path without it passes (Ok(false): X.509 left to the
    // application).
    for (extra, ok) in [(vec![&unrelated], false), (Vec::new(), true)] {
        let cand = x509_candidate(&x509, &id, "DNS:client.example", "clientAuth", &extra);
        let c = client(&x509, None)
            .with_client_trust_anchor_candidates(vec![cand])
            .unwrap();
        let (mut c, mut s1, rc, rs) = connect(c, s.clone());
        rc.unwrap();
        rs.unwrap();
        let req = s1.exported_authenticator_request(&[]).unwrap();
        let (auth, sel) = c.trust_anchor_exported_authenticator(&req, None).unwrap();
        assert_eq!(sel.as_deref(), Some(id.as_bytes()));
        let v = s1.validate_exported_authenticator(&req, &auth).unwrap();
        assert!(matches!(
            &v,
            ValidatedAuthenticator::Certificate {
                trust_anchor_matched: true,
                ..
            }
        ));
        let r = s1.verify_authenticator_trust_anchors(&v);
        if ok {
            assert!(!r.unwrap());
        } else {
            refused(
                r.map(|_| ()),
                AlertDescription::BadCertificate,
                CertificateError::Invalid,
            );
        }
    }
}
