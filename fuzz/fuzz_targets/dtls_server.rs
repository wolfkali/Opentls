//! DTLS server (1.3 or hardened 1.2, with *cookie*) fed arbitrary
//! datagrams (`DtlsConnection::recv`), interleaved with timer expiries
//! and emission: no panic.
#![no_main]

#[path = "../../crates/tls-proto/tests/common/mod.rs"]
#[allow(unreachable_pub, unused_imports)]
mod pki;

use libfuzzer_sys::fuzz_target;
use std::sync::{Arc, OnceLock};
use std::time::Instant;
use tls_proto::config::ServerConfig;
use tls_proto::dtls::{DtlsConfig, DtlsConnection, DtlsVersion};
use tls_proto::sign::SingleCert;
use tls_proto::suites::ProtocolVersion;
use tls_proto::ticket::AeadTicketer;
use tls_proto::verify::WebPkiVerifier;

fn configs() -> &'static [Arc<ServerConfig>; 2] {
    static C: OnceLock<[Arc<ServerConfig>; 2]> = OnceLock::new();
    C.get_or_init(|| {
        let ca = pki::Ca::new("AC fuzz");
        let cert = ca.certified(pki::Kind::P256, "DNS:serveur.example", "serverAuth");
        let base = ServerConfig::new(Arc::new(SingleCert(cert)))
            .with_alpn(&[b"coap"])
            .unwrap()
            .with_client_auth(Arc::new(WebPkiVerifier::new(ca.store()).optional()))
            .with_session_tickets(Arc::new(AeadTicketer::new(3600).unwrap()), 1)
            .unwrap();
        let v12 = base
            .clone()
            .with_protocol_versions(&[ProtocolVersion::Tls12])
            .unwrap();
        [Arc::new(base), Arc::new(v12)]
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
        cookie: sel & 2 == 2,
        // Connection ID (RFC 9146 / RFC 9147 §9) on bit 2.
        connection_id: (sel & 4 == 4).then(|| vec![0x5a; 4]),
        ..DtlsConfig::default()
    };
    let mut now = Instant::now();
    let Ok(mut s) = DtlsConnection::server(configs()[usize::from(v12)].clone(), dtls, now) else {
        return;
    };
    common_dtls::drive(&mut s, rest, &mut now);
});

mod common_dtls {
    include!("dtls_common.rs");
}
