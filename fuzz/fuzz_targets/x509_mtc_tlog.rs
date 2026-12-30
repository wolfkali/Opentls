//! Merkle Tree Certificates log side (experimental): tile paths
//! (tlog-tiles), landmark documents (mtc-tlog), prefix URL extensions, tile
//! and entry bundle splitting, the serving function on a fixed CA and the
//! conversion of its certificates to landmark-relative ones (any landmarks
//! document, any tile bytes) must not panic; canonical forms
//! re-encode to the input.
#![no_main]

use std::sync::OnceLock;

use formats_store::der::Time;
use formats_store::key::{KeySpec, PrivateKey};
use formats_store::signature::SignatureAlgorithm;
use libfuzzer_sys::fuzz_target;
use pki_x509::experimental::mtc::convert::LandmarkConversion;
use pki_x509::experimental::mtc::issue::{MtcCa, TbsTemplate};
use pki_x509::experimental::mtc::tai::TrustAnchorId;
use pki_x509::experimental::mtc::tlog::{
    LandmarksDocument, TilePath, parse_entry_bundle, parse_prefix_urls, parse_tile, serve,
};

/// CA `32473.1` with a few entries, a checkpoint and a landmark.
fn ca() -> &'static Option<(MtcCa, Vec<u8>)> {
    static CA: OnceLock<Option<(MtcCa, Vec<u8>)>> = OnceLock::new();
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
        let mut pending = None;
        for _ in 0..300 {
            pending = Some(
                ca.add(&TbsTemplate {
                    subject: vec![0x30, 0x00],
                    spki: spki.clone(),
                    not_before: Time::from_unix(1_796_083_200).ok()?,
                    not_after: Time::from_unix(1_796_688_000).ok()?,
                    extensions: Vec::new(),
                })
                .ok()?,
            );
        }
        ca.checkpoint(1_796_083_200).ok()?;
        ca.allocate_landmark(1_796_090_000).ok()?;
        let der = ca.standalone_certificate(&pending?).ok()?.der().to_vec();
        Some((ca, der))
    })
}

fuzz_target!(|data: &[u8]| {
    let now = 1_796_083_200;
    if let Ok(s) = core::str::from_utf8(data) {
        if let Ok(p) = TilePath::parse(s) {
            assert_eq!(p.to_path(), s);
        }
        if let Some((ca, _)) = ca() {
            let _ = serve(ca, s, now);
        }
    }
    if let Ok(d) = LandmarksDocument::parse(data, now) {
        assert_eq!(d.encode().as_bytes(), data);
        let _ = d.active_subtrees(now);
        if let Some((_, der)) = ca()
            && let Ok(c) = LandmarkConversion::new(der, &d)
        {
            let size = d.landmarks.first().map_or(0, |l| l.tree_size);
            let _ = c.tiles(size);
            let _ = c.certificate(size, |t| {
                let width = usize::try_from(t.width()).unwrap_or(0);
                Ok(data.iter().copied().cycle().take(width * 32).collect())
            });
        }
    }
    let _ = parse_prefix_urls(data);
    let w = u64::from(data.first().copied().unwrap_or(0));
    let _ = parse_entry_bundle(data.get(1..).unwrap_or(&[]), w);
    let _ = parse_tile(data, w);
});
