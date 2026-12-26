//! TLS client fed arbitrary "server" records (record layer, ServerHello,
//! HelloRetryRequest, encrypted messages, alerts): no panic, typed errors
//! only. A third configuration (hardened TLS 1.2 and 1.3, raw public keys
//! both ways, `max_fragment_length`) reaches those parsers.
#![no_main]

#[path = "../../crates/tls-proto/tests/common/mod.rs"]
#[allow(unreachable_pub, unused_imports)]
mod pki;

use libfuzzer_sys::fuzz_target;
use std::sync::{Arc, OnceLock};
use tls_proto::client::ClientConnection;
use tls_proto::config::{ClientConfig, MaxFragmentLength};
use tls_proto::rpk::CertificateType;
use tls_proto::suites::ProtocolVersion;
use tls_proto::verify::WebPkiVerifier;

fn configs() -> &'static [Arc<ClientConfig>; 3] {
    static C: OnceLock<[Arc<ClientConfig>; 3]> = OnceLock::new();
    C.get_or_init(|| {
        let ca = pki::Ca::new("AC fuzz");
        let base = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())));
        let both = base
            .clone()
            .with_protocol_versions(&[ProtocolVersion::Tls13, ProtocolVersion::Tls12])
            .unwrap();
        let rpk = both
            .clone()
            .with_server_certificate_types(&[CertificateType::RawPublicKey, CertificateType::X509])
            .unwrap()
            .with_client_certificate_types(&[CertificateType::RawPublicKey])
            .unwrap()
            .with_max_fragment_length(MaxFragmentLength::L512);
        [Arc::new(base), Arc::new(both), Arc::new(rpk)]
    })
}

fuzz_target!(|data: &[u8]| {
    let Some((&sel, mut rest)) = data.split_first() else {
        return;
    };
    let config = configs()[usize::from(sel % 3)].clone();
    let mut c = ClientConnection::new(config, "serveur.example").unwrap();
    let _ = c.take_tls();
    while !rest.is_empty() {
        let n = c.read_tls(rest);
        if c.process().is_err() || n == 0 {
            break;
        }
        rest = &rest[n..];
        let _ = c.take_tls();
    }
});
