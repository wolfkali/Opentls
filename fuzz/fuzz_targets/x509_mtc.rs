//! Merkle Tree Certificates (experimental, draft-ietf-plants-merkle-tree-certs-09):
//! `MTCProof`, `MTCLogEntry` and entry extension parsing (re-encoding of
//! what parses), trust anchor IDs, proof evaluation on untrusted sizes, CA
//! certificates and certificate verification must terminate without
//! panicking.
#![no_main]

use std::sync::OnceLock;

use formats_store::key::{KeySpec, PrivateKey};
use formats_store::signature::SignatureAlgorithm;
use libfuzzer_sys::fuzz_target;
use pki_x509::experimental::mtc::entry::{self, LogEntry};
use pki_x509::experimental::mtc::proof::{CosignerKey, MtcProof};
use pki_x509::experimental::mtc::tai::TrustAnchorId;
use pki_x509::experimental::mtc::tree;
use pki_x509::experimental::mtc::verify::MtcTrustAnchor;

/// Relying party for CA `32473.1` (fixed key).
fn rp() -> &'static Option<MtcTrustAnchor> {
    static RP: OnceLock<Option<MtcTrustAnchor>> = OnceLock::new();
    RP.get_or_init(|| {
        let k = PrivateKey::generate(KeySpec::Ed25519).ok()?;
        MtcTrustAnchor::new(CosignerKey {
            id: TrustAnchorId::from_dotted("32473.1").ok()?,
            key: k.public_key(),
            algorithm: SignatureAlgorithm::Ed25519,
        })
        .ok()
    })
}

/// Big-endian u64 from up to 8 bytes.
fn u64_at(data: &[u8], at: usize) -> u64 {
    data.iter()
        .skip(at)
        .take(8)
        .fold(0u64, |acc, &b| (acc << 8) | u64::from(b))
}

fuzz_target!(|data: &[u8]| {
    if let Ok(p) = MtcProof::parse(data) {
        let enc = p.encode().expect("a parsed proof re-encodes");
        assert_eq!(enc, data);
    }
    if let Ok(list) = entry::parse_extensions(data) {
        assert_eq!(entry::encode_extensions(&list).ok().as_deref(), Some(data));
    }
    let _ = LogEntry::parse(data);
    if let Ok(id) = TrustAnchorId::from_bytes(data) {
        let back = TrustAnchorId::from_dotted(&id.to_string()).expect("ASCII round trip");
        assert_eq!(back, id);
        let name = id.to_name_der().expect("name");
        assert_eq!(TrustAnchorId::from_name_der(&name).ok(), Some(id));
    }
    let _ = TrustAnchorId::from_name_der(data);

    // Proof evaluation with sizes and indices taken from the input.
    let (index, start, end, n) = (u64_at(data, 0), u64_at(data, 8), u64_at(data, 16), u64_at(data, 24));
    let rest = data.get(32..).unwrap_or(&[]);
    let leaf = tree::hash_leaf(b"");
    let _ = tree::evaluate_inclusion_proof(index, &leaf, start, end, rest);
    let _ = tree::verify_consistency_proof(n, start, end, rest, &leaf, &leaf);
    let _ = tree::covering_subtrees(start, end);
    let _ = tree::is_valid_subtree(start, end);

    let _ = MtcTrustAnchor::from_ca_certificate(data);
    if let Some(rp) = rp() {
        let _ = rp.verify_certificate(data);
    }
    let _ = entry::tbs_certificate_log_entry(data);
});
