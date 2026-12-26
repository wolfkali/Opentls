//! Merkle Tree Certificates log side (experimental): tile paths
//! (tlog-tiles), landmark documents (mtc-tlog), prefix URL extensions, tile
//! and entry bundle splitting, and the serving function on a fixed CA must
//! not panic; canonical forms re-encode to the input.
#![no_main]

use std::sync::OnceLock;

use formats_store::der::Time;
use formats_store::key::{KeySpec, PrivateKey};
use formats_store::signature::SignatureAlgorithm;
use libfuzzer_sys::fuzz_target;
use pki_x509::experimental::mtc::issue::{MtcCa, TbsTemplate};
use pki_x509::experimental::mtc::tai::TrustAnchorId;
use pki_x509::experimental::mtc::tlog::{
    LandmarksDocument, TilePath, parse_entry_bundle, parse_prefix_urls, parse_tile, serve,
};

/// CA `32473.1` with a few entries, a checkpoint and a landmark.
fn ca() -> &'static Option<MtcCa> {
    static CA: OnceLock<Option<MtcCa>> = OnceLock::new();
    CA.get_or_init(|| {
        let k = PrivateKey::generate(KeySpec::Ed25519).ok()?;
        let spki = k.public_key().to_der().ok()?;
        let mut ca = MtcCa::new(
            TrustAnchorId::from_dotted("32473.1").ok()?,
            1,
            k,
            SignatureAlgorithm::Ed25519,
        )
        .ok()?;
        for _ in 0..300 {
            ca.add(&TbsTemplate {
                subject: vec![0x30, 0x00],
                spki: spki.clone(),
                not_before: Time::from_unix(1_796_083_200).ok()?,
                not_after: Time::from_unix(1_796_688_000).ok()?,
                extensions: Vec::new(),
            })
            .ok()?;
        }
        ca.checkpoint(1_796_083_200).ok()?;
        ca.allocate_landmark(1_796_090_000).ok()?;
        Some(ca)
    })
}

fuzz_target!(|data: &[u8]| {
    let now = 1_796_083_200;
    if let Ok(s) = core::str::from_utf8(data) {
        if let Ok(p) = TilePath::parse(s) {
            assert_eq!(p.to_path(), s);
        }
        if let Some(ca) = ca() {
            let _ = serve(ca, s, now);
        }
    }
    if let Ok(d) = LandmarksDocument::parse(data, now) {
        assert_eq!(d.encode().as_bytes(), data);
        let _ = d.active_subtrees(now);
    }
    let _ = parse_prefix_urls(data);
    let w = u64::from(data.first().copied().unwrap_or(0));
    let _ = parse_entry_bundle(data.get(1..).unwrap_or(&[]), w);
    let _ = parse_tile(data, w);
});
