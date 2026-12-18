//! Real TLS client and server in one process, driven by a script read from
//! the input: each step forwards, alters, truncates, drops, duplicates or
//! replaces the next flight, injects raw bytes, or sends application data,
//! `KeyUpdate` or `close_notify`. The process generator is made
//! deterministic for each input (`crypto_core::rand::fuzzing_reset`,
//! feature `fuzzing-rng`), so the key shares and handshake keys are the same
//! at every run: the script reaches the encrypted handshake and the
//! post-handshake states, and every crash reproduces. TLS 1.3, hardened TLS
//! 1.2, with and without client authentication. No panic, typed errors only.
#![no_main]

#[path = "../../crates/tls-proto/tests/common/mod.rs"]
#[allow(unreachable_pub, unused_imports, dead_code)]
mod pki;

use libfuzzer_sys::fuzz_target;
use std::sync::{Arc, OnceLock};
use tls_proto::client::ClientConnection;
use tls_proto::config::{ClientConfig, ServerConfig};
use tls_proto::server::ServerConnection;
use tls_proto::sign::SingleCert;
use tls_proto::suites::ProtocolVersion;
use tls_proto::verify::WebPkiVerifier;

/// Common operations of both ends.
trait Peer {
    fn feed(&mut self, data: &[u8]) -> bool;
    fn out(&mut self) -> Vec<u8>;
    fn act(&mut self, op: u8);
}

macro_rules! peer {
    ($t:ty) => {
        impl Peer for $t {
            /// Feeds `data`; `false` once the connection failed.
            fn feed(&mut self, mut data: &[u8]) -> bool {
                while !data.is_empty() {
                    let n = self.read_tls(data);
                    if self.process().is_err() {
                        return false;
                    }
                    if n == 0 {
                        break;
                    }
                    data = data.get(n..).unwrap_or(&[]);
                }
                let mut buf = [0u8; 512];
                while self.recv(&mut buf) > 0 {}
                true
            }
            fn out(&mut self) -> Vec<u8> {
                self.take_tls()
            }
            fn act(&mut self, op: u8) {
                let _ = match op % 4 {
                    0 => self.send(b"fuzz application data"),
                    1 => self.key_update(false),
                    2 => self.key_update(true),
                    _ => self.close(),
                };
            }
        }
    };
}
peer!(ClientConnection);
peer!(ServerConnection);

/// (client, server) configurations: TLS 1.3, TLS 1.2, then the same with
/// a client certificate required.
fn configs() -> &'static [(Arc<ClientConfig>, Arc<ServerConfig>); 4] {
    static C: OnceLock<[(Arc<ClientConfig>, Arc<ServerConfig>); 4]> = OnceLock::new();
    C.get_or_init(|| {
        let ca = pki::Ca::new("AC fuzz");
        let scert = ca.certified(pki::Kind::P256, "DNS:serveur.example", "serverAuth");
        let ccert = ca.certified(pki::Kind::Ed25519, "DNS:client.example", "clientAuth");
        let make = |v: ProtocolVersion, mtls: bool| {
            let mut c = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())))
                .with_protocol_versions(&[v])
                .unwrap();
            let mut s = ServerConfig::new(Arc::new(SingleCert(scert.clone())))
                .with_protocol_versions(&[v])
                .unwrap();
            if mtls {
                c = c.with_client_auth(ccert.clone());
                s = s.with_client_auth(Arc::new(WebPkiVerifier::new(ca.store())));
            }
            (Arc::new(c), Arc::new(s))
        };
        [
            make(ProtocolVersion::Tls13, false),
            make(ProtocolVersion::Tls12, false),
            make(ProtocolVersion::Tls13, true),
            make(ProtocolVersion::Tls12, true),
        ]
    })
}

/// Applies step `op` (with argument bytes from `rest`) to the flight
/// `data` travelling towards `to`.
fn alter(op: u8, data: &mut Vec<u8>, rest: &mut &[u8]) -> Option<Vec<u8>> {
    let mut arg = || {
        let (&b, r) = rest.split_first()?;
        *rest = r;
        Some(b)
    };
    match op % 8 {
        // Forward unchanged.
        0 | 1 => {}
        // Flip one byte.
        2 => {
            let (pos, mask) = (usize::from(arg()?), arg()?);
            let len = data.len();
            if let Some(b) = data.get_mut(pos.checked_rem(len)?) {
                *b ^= mask | 1;
            }
        }
        // Truncate.
        3 => {
            let n = usize::from(arg()?);
            data.truncate(n);
        }
        // Drop.
        4 => data.clear(),
        // Duplicate (replayed records).
        5 => {
            let copy = data.clone();
            data.extend_from_slice(&copy);
        }
        // Replace with raw bytes from the input.
        6 => {
            let n = usize::from(arg()?);
            let take = rest.get(..n.min(rest.len()))?;
            *data = take.to_vec();
            *rest = rest.get(take.len()..)?;
        }
        // Keep for later delivery (reordering).
        _ => return Some(core::mem::take(data)),
    }
    None
}

fuzz_target!(|data: &[u8]| {
    let Some((&sel, mut rest)) = data.split_first() else {
        return;
    };
    if crypto_core::rand::fuzzing_reset(b"opentls tls-session").is_err() {
        return;
    }
    let (cc, sc) = &configs()[usize::from(sel & 3)];
    let Ok(mut c) = ClientConnection::new(cc.clone(), "serveur.example") else {
        return;
    };
    let mut s = ServerConnection::new(sc.clone());
    let (mut held_c, mut held_s): (Vec<u8>, Vec<u8>) = (Vec::new(), Vec::new());
    let (mut c_ok, mut s_ok) = (true, true);
    for _ in 0..64 {
        let Some((&op, r)) = rest.split_first() else {
            break;
        };
        rest = r;
        // Bit 7: direction; bit 6: action of an end instead of a flight.
        let to_server = op & 0x80 == 0;
        if op & 0x40 != 0 {
            if to_server {
                c.act(op);
            } else {
                s.act(op);
            }
            continue;
        }
        let (src, held): (&mut dyn Peer, &mut Vec<u8>) = if to_server {
            (&mut c, &mut held_s)
        } else {
            (&mut s, &mut held_c)
        };
        let mut flight = src.out();
        if let Some(kept) = alter(op, &mut flight, &mut rest) {
            held.extend_from_slice(&kept);
            continue;
        }
        let mut all = core::mem::take(held);
        all.extend_from_slice(&flight);
        if to_server {
            s_ok = s_ok && s.feed(&all);
        } else {
            c_ok = c_ok && c.feed(&all);
        }
        if !c_ok && !s_ok {
            break;
        }
    }
});
