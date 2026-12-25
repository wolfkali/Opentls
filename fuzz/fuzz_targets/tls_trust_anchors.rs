//! Experimental trust anchor IDs (draft-ietf-tls-trust-anchor-ids-08):
//! `RequestedTrustAnchorList` / `AvailableTrustAnchorList` parsing (what
//! parses re-encodes byte for byte) and the §5.3.1 pattern matching on
//! arbitrary bytes must terminate without panicking.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pki_x509::experimental::mtc::tai::{TrustAnchorIdPattern, pattern_contains};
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
});
