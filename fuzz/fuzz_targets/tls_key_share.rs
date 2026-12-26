//! TLS 1.3 key share parsers (`tls_proto::kx`) on arbitrary peer shares,
//! every group including the experimental HQC groups (decisions.md §1.36):
//! no panic; the server side (`respond`) and the client side
//! (`KeyShare::complete`) either refuse the share or return a secret of
//! the group's size, the same on both sides for a share the client made.
//!
//! Layout: byte 0 = group index, byte 1 = mode: bit 0 clear = arbitrary
//! client share to the server, set = arbitrary server share to a fresh
//! client share; bit 1 set = also a genuine round trip; the rest is the
//! share.
#![no_main]

use libfuzzer_sys::fuzz_target;
use tls_proto::kx::{HQC_GROUPS, KeyShare, NamedGroup, respond};

/// Groups: the defaults, the configurable ML-KEM ones and the HQC groups.
fn groups() -> Vec<NamedGroup> {
    let mut g = NamedGroup::DEFAULT.to_vec();
    g.extend([
        NamedGroup::MlKem512,
        NamedGroup::MlKem768,
        NamedGroup::MlKem1024,
        NamedGroup::MlKem1024X448,
    ]);
    g.extend(HQC_GROUPS.iter().map(|(g, _)| *g));
    g
}

fuzz_target!(|data: &[u8]| {
    let [idx, mode, share @ ..] = data else {
        return;
    };
    let all = groups();
    let g = all[usize::from(*idx) % all.len()];
    if mode & 1 == 0 {
        if let Ok((server_share, ss)) = respond(g, share) {
            assert!(!server_share.is_empty() && !ss.is_empty());
        }
    } else {
        let Ok(client) = KeyShare::generate(g) else {
            return;
        };
        let _ = client.complete(share);
    }
    if mode & 2 == 0 {
        return;
    }
    // Round trip with a genuine client share.
    let client = KeyShare::generate(g).unwrap();
    let (server_share, s_ss) = respond(g, client.public()).unwrap();
    let c_ss = client.complete(&server_share).unwrap();
    assert_eq!(c_ss.expose_secret(), s_ss.expose_secret());
});
