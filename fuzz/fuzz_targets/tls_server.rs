//! TLS server fed arbitrary "client" records (ClientHello and extensions,
//! TLS 1.3 and hardened TLS 1.2, subsequent messages, alerts): no panic.
//! Configuration with tickets and 0-RTT, external PSK store, ECH key and
//! OCSP stapling, and a raw public key configuration, so that those
//! parsers are reached.
#![no_main]

#[path = "../../crates/tls-proto/tests/common/mod.rs"]
#[allow(unreachable_pub, unused_imports)]
mod pki;

use libfuzzer_sys::fuzz_target;
use std::sync::{Arc, OnceLock};
use tls_proto::config::ServerConfig;
use tls_proto::server::ServerConnection;
use tls_proto::sign::SingleCert;
use tls_proto::suites::ProtocolVersion;
use tls_proto::verify::WebPkiVerifier;
use crypto_core::digest::DigestAlgorithm;
use tls_proto::ech::EchKey;
use tls_proto::psk::ExternalPsk;
use tls_proto::rpk::CertificateType;
use tls_proto::sign::{CertifiedKey, OcspResponder};
use tls_proto::ticket::{AeadTicketer, StrikeRegister};

/// Fixed (meaningless) OCSP response: the stapling path is exercised.
struct FixedOcsp;

impl OcspResponder for FixedOcsp {
    fn response(&self, _: &CertifiedKey) -> Result<Option<Vec<u8>>, tls_proto::Error> {
        Ok(Some(vec![0x30, 0x03, 0x0a, 0x01, 0x00]))
    }
}

fn configs() -> &'static [Arc<ServerConfig>; 3] {
    static C: OnceLock<[Arc<ServerConfig>; 3]> = OnceLock::new();
    C.get_or_init(|| {
        let ca = pki::Ca::new("AC fuzz");
        let cert = ca.certified(pki::Kind::P256, "DNS:serveur.example", "serverAuth");
        let psks = vec![
            ExternalPsk::new(b"fuzz-identity", &[7; 32], DigestAlgorithm::Sha256).unwrap(),
        ];
        let base = ServerConfig::new(Arc::new(SingleCert(cert)))
            .with_alpn(&[b"h2", b"http/1.1"])
            .unwrap()
            .with_client_auth(Arc::new(WebPkiVerifier::new(ca.store()).optional()))
            .with_session_tickets(Arc::new(AeadTicketer::new(3600).unwrap()), 2)
            .unwrap()
            .with_early_data(16_384, Arc::new(StrikeRegister::new(64)))
            .unwrap()
            .with_external_psks(Arc::new(psks))
            .with_ech_keys(vec![EchKey::generate(1, "public.example").unwrap()])
            .with_ocsp_responder(Arc::new(FixedOcsp));
        let both = base
            .clone()
            .with_protocol_versions(&[ProtocolVersion::Tls13, ProtocolVersion::Tls12])
            .unwrap();
        // Raw public keys both ways (RFC 7250, TLS 1.3 and 1.2).
        let rpk = both
            .clone()
            .with_server_certificate_types(&[CertificateType::RawPublicKey, CertificateType::X509])
            .unwrap()
            .with_client_certificate_types(&[CertificateType::RawPublicKey, CertificateType::X509])
            .unwrap();
        [Arc::new(base), Arc::new(both), Arc::new(rpk)]
    })
}

fuzz_target!(|data: &[u8]| {
    let Some((&sel, mut rest)) = data.split_first() else {
        return;
    };
    let mut s = ServerConnection::new(configs()[usize::from(sel % 3)].clone());
    while !rest.is_empty() {
        let n = s.read_tls(rest);
        if s.process().is_err() || n == 0 {
            break;
        }
        rest = &rest[n..];
        let _ = s.take_tls();
    }
});
