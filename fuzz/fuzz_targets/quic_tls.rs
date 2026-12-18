//! TLS interface for QUIC (RFC 9001): client and server fed arbitrary
//! CRYPTO data per level, transport parameters extension included: no
//! panic.
#![no_main]

#[path = "../../crates/tls-proto/tests/common/mod.rs"]
#[allow(unreachable_pub, unused_imports)]
mod pki;

use libfuzzer_sys::fuzz_target;
use std::sync::{Arc, OnceLock};
use tls_proto::client::ClientConnection;
use tls_proto::config::{ClientConfig, ServerConfig};
use tls_proto::quic::tls::Level;
use tls_proto::server::ServerConnection;
use tls_proto::sign::SingleCert;
use tls_proto::verify::WebPkiVerifier;

fn configs() -> &'static (Arc<ClientConfig>, Arc<ServerConfig>) {
    static C: OnceLock<(Arc<ClientConfig>, Arc<ServerConfig>)> = OnceLock::new();
    C.get_or_init(|| {
        let ca = pki::Ca::new("AC fuzz");
        let cert = ca.certified(pki::Kind::P256, "DNS:serveur.example", "serverAuth");
        let client = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())))
            .with_alpn(&[b"h3"])
            .unwrap();
        let server = ServerConfig::new(Arc::new(SingleCert(cert)))
            .with_alpn(&[b"h3"])
            .unwrap();
        (Arc::new(client), Arc::new(server))
    })
}

/// Chunks `level (1 byte) ‖ length (2 bytes) ‖ data`.
fn feed(mut rest: &[u8], mut read: impl FnMut(Level, &[u8]) -> bool) {
    while let [l, a, b, tail @ ..] = rest {
        let n = usize::from(u16::from_be_bytes([*a, *b])).min(tail.len());
        let (d, tail) = tail.split_at(n);
        rest = tail;
        let level = match l % 3 {
            0 => Level::Initial,
            1 => Level::Handshake,
            _ => Level::OneRtt,
        };
        if !read(level, d) {
            break;
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    let (cc, sc) = configs();
    let params = vec![0x01, 0x02, 0x40, 0x64];
    if sel & 1 == 0 {
        let Ok(mut s) = ServerConnection::new_quic(sc.clone(), params) else {
            return;
        };
        feed(rest, |level, d| {
            let ok = s.quic_read_handshake(level, d).is_ok() && s.process().is_ok();
            while s.quic_write_handshake().is_some() {}
            while s.quic_next_key().is_some() {}
            let _ = s.quic_peer_transport_parameters();
            ok
        });
    } else {
        let Ok(mut c) = ClientConnection::new_quic(cc.clone(), "serveur.example", params, None)
        else {
            return;
        };
        while c.quic_write_handshake().is_some() {}
        feed(rest, |level, d| {
            let ok = c.quic_read_handshake(level, d).is_ok() && c.process().is_ok();
            while c.quic_write_handshake().is_some() {}
            while c.quic_next_key().is_some() {}
            let _ = c.quic_peer_transport_parameters();
            ok
        });
    }
});
