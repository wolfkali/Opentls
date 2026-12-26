//! DTLS client (1.3 or hardened 1.2) fed arbitrary "server" datagrams
//! (`DtlsConnection::recv`), interleaved with timer expiries and
//! emission: no panic. Bit 3 of the selector removes the request of
//! `max_fragment_length` and raw public keys made by default.
#![no_main]

#[path = "../../crates/tls-proto/tests/common/mod.rs"]
#[allow(unreachable_pub, unused_imports)]
mod pki;

use libfuzzer_sys::fuzz_target;
use std::sync::{Arc, OnceLock};
use std::time::Instant;
use tls_proto::config::{ClientConfig, MaxFragmentLength};
use tls_proto::dtls::{DtlsConfig, DtlsConnection, DtlsVersion};
use tls_proto::rpk::CertificateType;
use tls_proto::suites::ProtocolVersion;
use tls_proto::verify::WebPkiVerifier;

fn configs() -> &'static [Arc<ClientConfig>; 4] {
    static C: OnceLock<[Arc<ClientConfig>; 4]> = OnceLock::new();
    C.get_or_init(|| {
        let ca = pki::Ca::new("AC fuzz");
        let base = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())))
            .with_alpn(&[b"coap"])
            .unwrap();
        let v12 = base
            .clone()
            .with_protocol_versions(&[ProtocolVersion::Tls12])
            .unwrap();
        // max_fragment_length (RFC 6066 §4) and raw public keys (RFC 7250).
        let limited = |c: &ClientConfig| {
            c.clone()
                .with_max_fragment_length(MaxFragmentLength::L512)
                .with_server_certificate_types(&[
                    CertificateType::RawPublicKey,
                    CertificateType::X509,
                ])
                .unwrap()
        };
        [
            Arc::new(limited(&base)),
            Arc::new(limited(&v12)),
            Arc::new(base),
            Arc::new(v12),
        ]
    })
}

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    let v12 = sel & 1 == 1;
    let dtls = DtlsConfig {
        version: if v12 {
            DtlsVersion::Dtls12
        } else {
            DtlsVersion::Dtls13
        },
        // Connection ID (RFC 9146 / RFC 9147 §9) on bit 2.
        connection_id: (sel & 4 == 4).then(|| vec![0x5a; 4]),
        ..DtlsConfig::default()
    };
    let mut now = Instant::now();
    let Ok(mut c) = DtlsConnection::client(
        configs()[usize::from(v12) + if sel & 8 == 8 { 2 } else { 0 }].clone(),
        "serveur.example",
        dtls,
        None,
        now,
    ) else {
        return;
    };
    let mut out = Vec::new();
    while c.poll_transmit(now, &mut out).is_some() {}
    common_dtls::drive(&mut c, rest, &mut now);
});

mod common_dtls {
    include!("dtls_common.rs");
}
