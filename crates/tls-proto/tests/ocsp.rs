//! OCSP stapling (`status_request`) with real responses signed by the
//! issuing CA and checked by `WebPkiVerifier` (`pki-x509` revocation):
//! `good` accepted, `revoked` refused (`certificate_revoked`), malformed
//! response refused (`bad_certificate_status_response`), TLS 1.3 and
//! TLS 1.2.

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
use tls_proto::sign::{CertifiedKey, OcspResponder, SingleCert};
use tls_proto::suites::ProtocolVersion;
use tls_proto::verify::WebPkiVerifier;

const HOST: &str = "serveur.example";

/// Responder returning a fixed response.
struct Fixed(Vec<u8>);

impl OcspResponder for Fixed {
    fn response(&self, _: &CertifiedKey) -> Result<Option<Vec<u8>>, tls_proto::Error> {
        Ok(Some(self.0.clone()))
    }
}

/// OCSP response of status `status` for `leaf`, signed by the CA.
fn response(ca: &Ca, leaf: &[u8], status: CertStatus) -> Vec<u8> {
    let leaf = pki_x509::Certificate::parse(leaf).unwrap();
    let issuer = ca.cert.cert().unwrap();
    let id = CertId::new(
        CertIdHash::Digest(crypto_core::digest::DigestAlgorithm::Sha256),
        &leaf,
        &issuer,
    )
    .unwrap();
    let now = Time::now().unwrap();
    let b = ResponseBuilder {
        responses: vec![SingleResponseSpec {
            cert_id: id,
            status,
            this_update: Time::from_unix(now.unix() - 60).unwrap(),
            next_update: Some(Time::from_unix(now.unix() + 3600).unwrap()),
            extensions: Vec::new(),
        }],
        ..ResponseBuilder::default()
    };
    b.sign(&ca.key, &ca.cert, None).unwrap().der().to_vec()
}

fn handshake(
    ca: &Ca,
    versions: &[ProtocolVersion],
    staple: impl FnOnce(&[u8]) -> Vec<u8>,
) -> (Result<(), tls_proto::Error>, Result<(), tls_proto::Error>) {
    let cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let ocsp = staple(&cert.chain()[0]);
    let cc = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())))
        .with_protocol_versions(versions)
        .unwrap()
        .with_ocsp_stapling();
    let sc = ServerConfig::new(Arc::new(SingleCert(cert)))
        .with_protocol_versions(versions)
        .unwrap()
        .with_ocsp_responder(Arc::new(Fixed(ocsp)));
    let mut c = ClientConnection::new(Arc::new(cc), HOST).unwrap();
    let mut s = ServerConnection::new(Arc::new(sc));
    pump(&mut c, &mut s)
}

#[test]
fn stapled_ocsp_good_revoked_malformed() {
    let ca = Ca::new("OCSP CA");
    for versions in [&[ProtocolVersion::Tls13][..], &[ProtocolVersion::Tls12]] {
        let (rc, rs) = handshake(&ca, versions, |leaf| response(&ca, leaf, CertStatus::Good));
        rc.unwrap();
        rs.unwrap();
        let revoked = |leaf: &[u8]| {
            let t = Time::from_unix(Time::now().unwrap().unix() - 600).unwrap();
            response(
                &ca,
                leaf,
                CertStatus::Revoked {
                    time: t,
                    reason: Some(1),
                },
            )
        };
        let (rc, _) = handshake(&ca, versions, revoked);
        assert_eq!(
            rc.unwrap_err().alert(),
            Some(AlertDescription::CertificateRevoked),
            "{versions:?}"
        );
        let (rc, _) = handshake(&ca, versions, |_| vec![0x30, 0x03, 0x0a, 0x01, 0x07]);
        assert_eq!(
            rc.unwrap_err().alert(),
            Some(AlertDescription::BadCertificateStatusResponse),
            "{versions:?}"
        );
    }
}
