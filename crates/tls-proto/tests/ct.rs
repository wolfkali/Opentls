//! Certificate Transparency (decisions.md §1.32): SCTs requested by the
//! client, sent by the server in the TLS 1.3 `CertificateEntry` or the
//! TLS 1.2 `ServerHello`, embedded in the certificate or carried by the
//! stapled OCSP response; "N valid SCTs from distinct logs" policy met and
//! not met; deferred verification. Test logs and SCTs are made at run time
//! (P-256 log keys generated here).

#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

mod common;

use common::{Ca, Kind, pump};
use crypto_core::ec::{EcCurve, EcPrivateKey};
use formats_store::der::Time;
use formats_store::key::PrivateKey;
use pki_x509::X509;
use pki_x509::ct::{CtLog, CtPolicy, Sct, SctSource, SctStatus, SignedEntry};
use pki_x509::ocsp::{
    CertId, CertIdHash, CertStatus, OwnedExtension, ResponseBuilder, SingleResponseSpec,
};
use std::sync::Arc;
use tls_proto::CertificateError;
use tls_proto::alert::AlertDescription;
use tls_proto::client::ClientConnection;
use tls_proto::config::{ClientConfig, ServerConfig};
use tls_proto::server::ServerConnection;
use tls_proto::sign::{CertifiedKey, LocalSigningKey, OcspResponder, SctDelivery, SingleCert};
use tls_proto::step::{Completion, PendingOperation, Step};
use tls_proto::suites::ProtocolVersion;
use tls_proto::verify::{ServerCertVerifier, WebPkiVerifier};

const HOST: &str = "serveur.example";

fn now_ms() -> u64 {
    u64::try_from(Time::now().unwrap().unix()).unwrap() * 1000
}

/// Test log: key and log entry.
fn log(name: &str) -> (PrivateKey, CtLog) {
    let k = PrivateKey::Ec(EcPrivateKey::generate(EcCurve::P256).unwrap());
    let l = CtLog::from_spki_der(name, &k.public_key().to_der().unwrap()).unwrap();
    (k, l)
}

/// Server leaf; with `embed`, re-issued with a precertificate SCT from
/// that log.
fn leaf(ca: &Ca, embed: Option<&PrivateKey>) -> (X509, PrivateKey) {
    let (cert, key) = ca.issue(
        Kind::P256,
        &format!("DNS:{HOST}"),
        "serverAuth",
        (-60, 86_400),
    );
    let Some(lk) = embed else {
        return (cert, key);
    };
    let c = cert.cert().unwrap();
    let ca_spki = ca.cert.cert().unwrap().spki.to_vec();
    let entry = SignedEntry::Precert {
        issuer_key_hash: crypto_core::digest::Sha256::digest(&ca_spki),
        tbs: c.tbs.to_vec(),
    };
    let sct = Sct::sign_v1(lk, now_ms() - 1000, &[], &entry).unwrap();
    let list = pki_x509::ct::encode_sct_list(&[sct]).unwrap();
    let mut b = pki_x509::issue::CertBuilder {
        serial: c.serial.to_vec(),
        issuer: c.issuer.raw.to_vec(),
        subject: c.subject.raw.to_vec(),
        not_before: c.not_before,
        not_after: c.not_after,
        spki: c.spki.to_vec(),
        extensions: c.extensions.iter().map(OwnedExtension::from_ext).collect(),
        force_v1: false,
    };
    b.extensions.push(OwnedExtension {
        oid: pki_x509::ct::oids::PRECERT_SCTS.as_bytes().to_vec(),
        critical: false,
        value: pki_x509::ct::extension_value(&list).unwrap(),
    });
    (b.sign(&ca.key, None).unwrap(), key)
}

/// TLS SCT list for `cert` from the logs `keys`.
fn tls_list(cert: &X509, keys: &[&PrivateKey]) -> Vec<u8> {
    let entry = SignedEntry::X509(cert.der().to_vec());
    let scts: Vec<Sct> = keys
        .iter()
        .map(|k| Sct::sign_v1(k, now_ms() - 1000, &[], &entry).unwrap())
        .collect();
    pki_x509::ct::encode_sct_list(&scts).unwrap()
}

/// OCSP `good` response for `cert` carrying an SCT of the log `k`.
fn ocsp_with_sct(ca: &Ca, cert: &X509, k: &PrivateKey) -> Vec<u8> {
    let id = CertId::new(
        CertIdHash::Digest(crypto_core::digest::DigestAlgorithm::Sha256),
        &cert.cert().unwrap(),
        &ca.cert.cert().unwrap(),
    )
    .unwrap();
    let now = Time::now().unwrap();
    let b = ResponseBuilder {
        responses: vec![SingleResponseSpec {
            cert_id: id,
            status: CertStatus::Good,
            this_update: Time::from_unix(now.unix() - 60).unwrap(),
            next_update: Some(Time::from_unix(now.unix() + 3600).unwrap()),
            extensions: vec![OwnedExtension {
                oid: pki_x509::ct::oids::OCSP_SCTS.as_bytes().to_vec(),
                critical: false,
                value: pki_x509::ct::extension_value(&tls_list(cert, &[k])).unwrap(),
            }],
        }],
        ..ResponseBuilder::default()
    };
    b.sign(&ca.key, &ca.cert, None).unwrap().der().to_vec()
}

struct Fixed(Vec<u8>);

impl OcspResponder for Fixed {
    fn response(&self, _: &CertifiedKey) -> Result<Option<Vec<u8>>, tls_proto::Error> {
        Ok(Some(self.0.clone()))
    }
}

/// Server configuration with `cert`, optional SCT list and OCSP response.
fn server(
    versions: &[ProtocolVersion],
    cert: &X509,
    key: PrivateKey,
    scts: Option<Vec<u8>>,
    ocsp: Option<Vec<u8>>,
) -> ServerConfig {
    let mut ck = CertifiedKey::new(
        vec![cert.der().to_vec()],
        Arc::new(LocalSigningKey::new(key).unwrap()),
    )
    .unwrap();
    if let Some(l) = scts {
        ck = ck.with_sct_list(l, SctDelivery::default()).unwrap();
    }
    let mut sc = ServerConfig::new(Arc::new(SingleCert(Arc::new(ck))))
        .with_protocol_versions(versions)
        .unwrap();
    if let Some(o) = ocsp {
        sc = sc.with_ocsp_responder(Arc::new(Fixed(o)));
    }
    sc
}

const BOTH: [&[ProtocolVersion]; 2] = [&[ProtocolVersion::Tls13], &[ProtocolVersion::Tls12]];

#[test]
fn tls_extension_policy_met_and_not_met() {
    let ca = Ca::new("CT CA");
    let (ka, la) = log("A");
    let (_, lb) = log("B");
    for versions in BOTH {
        let (cert, key) = leaf(&ca, None);
        let list = tls_list(&cert, &[&ka]);
        let sc = Arc::new(server(versions, &cert, key, Some(list.clone()), None));
        let run = |min: usize| {
            let cc = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())))
                .with_protocol_versions(versions)
                .unwrap()
                .with_ct_policy(CtPolicy::new(vec![la.clone(), lb.clone()], min));
            let mut c = ClientConnection::new(Arc::new(cc), HOST).unwrap();
            let mut s = ServerConnection::new(Arc::clone(&sc));
            let (rc, _) = pump(&mut c, &mut s);
            (rc, c)
        };
        let (rc, c) = run(1);
        rc.unwrap();
        assert_eq!(c.peer_sct_list(), Some(list.as_slice()), "{versions:?}");
        let ev = c.certificate_transparency().unwrap();
        assert_eq!(ev.distinct_valid_logs, 1);
        assert_eq!(ev.scts[0].source, SctSource::TlsExtension);
        assert_eq!(ev.scts[0].status, SctStatus::Valid);
        assert_eq!(ev.scts[0].log_name.as_deref(), Some("A"));
        let (rc, c) = run(2);
        let e = rc.unwrap_err();
        assert_eq!(e.alert(), Some(AlertDescription::HandshakeFailure));
        assert_eq!(e.certificate_error(), Some(CertificateError::CtPolicy));
        assert!(!c.certificate_transparency().unwrap().satisfied);
        // Without CT on the client: nothing requested, nothing sent.
        let cc = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())))
            .with_protocol_versions(versions)
            .unwrap();
        let mut c = ClientConnection::new(Arc::new(cc), HOST).unwrap();
        let mut s = ServerConnection::new(Arc::clone(&sc));
        let (rc, rs) = pump(&mut c, &mut s);
        rc.unwrap();
        rs.unwrap();
        assert_eq!(c.peer_sct_list(), None);
        assert!(c.certificate_transparency().is_none());
        // Request only (C ABI mode): the list is kept, nothing judged.
        let cc = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())))
            .with_protocol_versions(versions)
            .unwrap()
            .with_sct_request();
        let mut c = ClientConnection::new(Arc::new(cc), HOST).unwrap();
        let mut s = ServerConnection::new(Arc::clone(&sc));
        pump(&mut c, &mut s).0.unwrap();
        assert_eq!(c.peer_sct_list(), Some(list.as_slice()));
        assert!(c.certificate_transparency().is_none());
    }
}

#[test]
fn embedded_and_ocsp_scts() {
    let ca = Ca::new("CT CA");
    let (ka, la) = log("A");
    let (kb, lb) = log("B");
    for versions in BOTH {
        // Embedded SCT from A (issuer: the trust anchor, not sent) + OCSP
        // SCT from B: two distinct logs.
        let (cert, key) = leaf(&ca, Some(&ka));
        let ocsp = ocsp_with_sct(&ca, &cert, &kb);
        let sc = server(versions, &cert, key, None, Some(ocsp));
        let cc = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())))
            .with_protocol_versions(versions)
            .unwrap()
            .with_ocsp_stapling()
            .with_ct_policy(CtPolicy::new(vec![la.clone(), lb.clone()], 2));
        let mut c = ClientConnection::new(Arc::new(cc), HOST).unwrap();
        let mut s = ServerConnection::new(Arc::new(sc));
        pump(&mut c, &mut s).0.unwrap();
        let ev = c.certificate_transparency().unwrap();
        let got: Vec<_> = ev.scts.iter().map(|s| (s.source, s.status)).collect();
        assert_eq!(
            got,
            [
                (SctSource::OcspResponse, SctStatus::Valid),
                (SctSource::X509Extension, SctStatus::Valid)
            ],
            "{versions:?}"
        );
    }
}

/// Verifier that always defers to the caller.
struct Deferring;

impl ServerCertVerifier for Deferring {
    fn verify_server_cert(
        &self,
        _: &[u8],
        _: &[&[u8]],
        _: &str,
        _: Option<&[u8]>,
    ) -> Result<Step<()>, tls_proto::Error> {
        Ok(Step::Deferred)
    }
}

#[test]
fn deferred_verification_still_applies_the_policy() {
    let ca = Ca::new("CT CA");
    let (ka, la) = log("A");
    for versions in BOTH {
        for (min, ok) in [(1, true), (2, false)] {
            let (cert, key) = leaf(&ca, None);
            let sc = server(versions, &cert, key, Some(tls_list(&cert, &[&ka])), None);
            let cc = ClientConfig::new(Arc::new(Deferring))
                .with_protocol_versions(versions)
                .unwrap()
                .with_ct_policy(CtPolicy::new(vec![la.clone()], min));
            let mut c = ClientConnection::new(Arc::new(cc), HOST).unwrap();
            let mut s = ServerConnection::new(Arc::new(sc));
            pump(&mut c, &mut s).0.unwrap();
            assert!(matches!(
                c.pending_operation(),
                Some(PendingOperation::VerifyServerCertificate { .. })
            ));
            let r = c.complete_operation(Completion::Verified(Ok(())));
            assert_eq!(r.is_ok(), ok, "{versions:?} {min}");
            if ok {
                pump(&mut c, &mut s).0.unwrap();
                assert!(!c.is_handshaking());
            }
        }
    }
}
