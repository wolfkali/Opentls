//! Experimental trust anchor IDs (draft-ietf-tls-trust-anchor-ids-08):
//! `RequestedTrustAnchorList` / `AvailableTrustAnchorList` parsing (what
//! parses re-encodes byte for byte) and the §5.3.1 pattern matching on
//! arbitrary bytes must terminate without panicking; timestamped landmark
//! group arithmetic (MTC draft-09 §8.2.2) on arbitrary times never
//! overflows, and a landmark pattern contains the group of its last tick.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pki_x509::experimental::mtc::tai::{
    TimestampedLandmarkGroups, TrustAnchorId, TrustAnchorIdPattern, pattern_contains,
};
use tls_proto::codec::Writer;
use tls_proto::trust_anchors::{parse_available, parse_requested, write_list};

fuzz_target!(|data: &[u8]| {
    if let Ok(ids) = parse_requested(data) {
        let mut out = Vec::new();
        assert!(write_list(&mut Writer::new(&mut out), &ids).is_ok());
        assert_eq!(out, data);
    }
    let _ = parse_available(data);
    // Pattern / ID split at the first byte's value.
    let cut = usize::from(data.first().copied().unwrap_or(0)).min(data.len());
    let (pattern, id) = data.split_at(cut);
    let contained = pattern_contains(pattern, id);
    if let Ok(p) = TrustAnchorIdPattern::from_bytes(pattern) {
        assert_eq!(p.contains(id), contained);
    }
    // Timestamped landmark groups: five little-endian u64 values.
    let n = |i: usize| {
        data.get(i..i + 8)
            .and_then(|s| <[u8; 8]>::try_from(s).ok())
            .map_or(0, u64::from_le_bytes)
    };
    if data.len() >= 40
        && let Ok(base) = TrustAnchorId::from_arcs(&[32473, 1])
        && let Ok(g) = TimestampedLandmarkGroups::new(base, n(0), n(8))
    {
        let _ = g.tick_at(n(16));
        let _ = g.relying_party_id(n(24), Some(n(16)));
        let v = n(24) % 8;
        if let Ok(p) = g.landmark_pattern(v, None, n(16), n(32)) {
            let last = n(32).checked_sub(1).and_then(|t| g.tick_at(t));
            if let Some(Ok(id)) = last.map(|t| g.group_id(v, t)) {
                assert!(p.contains(id.as_bytes()));
            }
        }
    }
});
