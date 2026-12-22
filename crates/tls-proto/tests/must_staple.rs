//! Must-staple (RFC 7633 TLS Feature extension, `status_request`):
//! a client that requested OCSP stapling refuses a must-staple server
//! certificate sent without a stapled response
//! (`bad_certificate_status_response`); a stapled response is judged as
//! usual (good accepted, revoked or expired refused); a client that did not
//! request stapling, a certificate without the extension or with only
//! `status_request_v2` (never offered by OpenTLS) are unaffected. TLS 1.3
//! and hardened TLS 1.2.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

mod common;

use common::{Ca, Kind, pump};
use formats_store::der::Time;
use pki_x509::ocsp::{CertId, CertIdHash, CertStatus, ResponseBuilder, SingleResponseSpec};
use std::sync::Arc;
use tls_proto::alert::AlertDescription;
use tls_proto::client::ClientConnection;
use tls_proto::config::{ClientConfig, ServerConfig};
use tls_proto::server::ServerConnection;
use tls_proto::sign::{CertifiedKey, LocalSigningKey, OcspResponder, SingleCert};
use tls_proto::suites::ProtocolVersion;
use tls_proto::verify::WebPkiVerifier;

const HOST: &str = "serveur.example";
/// `TLSFeature ::= SEQUENCE OF INTEGER` with `status_request` (5).
const MUST_STAPLE: &str = "DER:3003020105";
/// `status_request_v2` (17) only.
const STAPLE_V2: &str = "DER:3003020111";

struct Fixed(Vec<u8>);

impl OcspResponder for Fixed {
    fn response(&self, _: &CertifiedKey) -> Result<Option<Vec<u8>>, tls_proto::Error> {
        Ok(Some(self.0.clone()))
    }
}

/// Stapled response wanted from the server.
#[derive(Clone, Copy, Debug)]
enum Staple {
    None,
    Good,
    Revoked,
    Expired,
}

fn response(ca: &Ca, leaf: &[u8], status: CertStatus, window: (i64, i64)) -> Vec<u8> {
    let leaf = pki_x509::Certificate::parse(leaf).unwrap();
    let issuer = ca.cert.cert().unwrap();
    let id = CertId::new(
        CertIdHash::Digest(crypto_core::digest::DigestAlgorithm::Sha256),
        &leaf,
        &issuer,
    )
    .unwrap();
    let now = Time::now().unwrap().unix();
    let b = ResponseBuilder {
        responses: vec![SingleResponseSpec {
            cert_id: id,
            status,
            this_update: Time::from_unix(now + window.0).unwrap(),
            next_update: Some(Time::from_unix(now + window.1).unwrap()),
            extensions: Vec::new(),
        }],
        ..ResponseBuilder::default()
    };
    b.sign(&ca.key, &ca.cert, None).unwrap().der().to_vec()
}

fn handshake(
    ca: &Ca,
    versions: &[ProtocolVersion],
    feature: Option<&str>,
    request: bool,
    staple: Staple,
) -> Result<(), tls_proto::Error> {
    let extra: Vec<(&str, &str)> = feature.map(|f| ("tlsfeature", f)).into_iter().collect();
    let (cert, key) = ca.issue_with(
        Kind::P256,
        &format!("DNS:{HOST}"),
        "serverAuth",
        (-60, 86_400),
        &extra,
    );
    let leaf = cert.der().to_vec();
    if let Some(f) = feature {
        let parsed = pki_x509::Certificate::parse(&leaf).unwrap();
        let ext = parsed.extension(pki_x509::extension::TLS_FEATURE).unwrap();
        let want = if f == MUST_STAPLE { 5u8 } else { 17 };
        assert_eq!(
            pki_x509::extension::tls_features(ext.value).unwrap(),
            vec![&[want][..]]
        );
    }
    let certified = Arc::new(
        CertifiedKey::new(
            vec![leaf.clone()],
            Arc::new(LocalSigningKey::new(key).unwrap()),
        )
        .unwrap(),
    );
    let mut cc = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())))
        .with_protocol_versions(versions)
        .unwrap();
    if request {
        cc = cc.with_ocsp_stapling();
    }
    let mut sc = ServerConfig::new(Arc::new(SingleCert(certified)))
        .with_protocol_versions(versions)
        .unwrap();
    let past = Time::from_unix(Time::now().unwrap().unix() - 600).unwrap();
    let ocsp = match staple {
        Staple::None => None,
        Staple::Good => Some(response(ca, &leaf, CertStatus::Good, (-60, 3600))),
        Staple::Revoked => Some(response(
            ca,
            &leaf,
            CertStatus::Revoked {
                time: past,
                reason: Some(1),
            },
            (-60, 3600),
        )),
        Staple::Expired => Some(response(ca, &leaf, CertStatus::Good, (-7200, -3600))),
    };
    if let Some(r) = ocsp {
        sc = sc.with_ocsp_responder(Arc::new(Fixed(r)));
    }
    let mut c = ClientConnection::new(Arc::new(cc), HOST).unwrap();
    let mut s = ServerConnection::new(Arc::new(sc));
    pump(&mut c, &mut s).0
}

#[test]
fn must_staple_enforced_when_stapling_requested() {
    let ca = Ca::new("Must-staple CA");
    for versions in [&[ProtocolVersion::Tls13][..], &[ProtocolVersion::Tls12]] {
        let ms = Some(MUST_STAPLE);
        handshake(&ca, versions, ms, true, Staple::Good).unwrap();
        let e = handshake(&ca, versions, ms, true, Staple::None).unwrap_err();
        assert_eq!(
            e.alert(),
            Some(AlertDescription::BadCertificateStatusResponse),
            "{versions:?}: {e:?}"
        );
        let e = handshake(&ca, versions, ms, true, Staple::Revoked).unwrap_err();
        assert_eq!(
            e.alert(),
            Some(AlertDescription::CertificateRevoked),
            "{versions:?}"
        );
        let e = handshake(&ca, versions, ms, true, Staple::Expired).unwrap_err();
        assert_eq!(
            e.alert(),
            Some(AlertDescription::BadCertificateStatusResponse),
            "{versions:?}: {e:?}"
        );
    }
}

#[test]
fn must_staple_not_applicable() {
    let ca = Ca::new("Must-staple CA");
    for versions in [&[ProtocolVersion::Tls13][..], &[ProtocolVersion::Tls12]] {
        // Stapling not requested: RFC 7633 §4.3.3 binds only the features
        // of both the ClientHello and the certificate.
        handshake(&ca, versions, Some(MUST_STAPLE), false, Staple::None).unwrap();
        // No TLS Feature extension.
        handshake(&ca, versions, None, true, Staple::None).unwrap();
        handshake(&ca, versions, None, true, Staple::Good).unwrap();
        // status_request_v2 only: never offered by OpenTLS.
        handshake(&ca, versions, Some(STAPLE_V2), true, Staple::None).unwrap();
    }
}
