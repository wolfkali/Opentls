//! Merkle Tree Certificates log side (experimental): tlog-witness request
//! and response parsing must not panic (canonical requests re-encode to
//! the input), and a witness following one log must answer any body with a
//! response or a status, never a panic.
#![no_main]

use std::cell::RefCell;

use formats_store::key::{KeySpec, PrivateKey};
use formats_store::signature::SignatureAlgorithm;
use libfuzzer_sys::fuzz_target;
use pki_x509::experimental::mtc::proof::CosignerKey;
use pki_x509::experimental::mtc::tai::TrustAnchorId;
use pki_x509::experimental::mtc::witness::{
    AddCheckpointRequest, SignSubtreeRequest, Witness, parse_conflict_body,
    parse_subtree_response,
};

/// Witness `44363.5` following log `32473.1.0.1` (Ed25519 keys).
fn witness() -> Option<Witness> {
    let log_key = PrivateKey::generate(KeySpec::Ed25519).ok()?;
    let ca = CosignerKey {
        id: TrustAnchorId::from_dotted("32473.1").ok()?,
        key: log_key.public_key(),
        algorithm: SignatureAlgorithm::Ed25519,
    };
    let mut w = Witness::new(
        TrustAnchorId::from_dotted("44363.5").ok()?,
        PrivateKey::generate(KeySpec::Ed25519).ok()?,
        SignatureAlgorithm::Ed25519,
    )
    .ok()?;
    w.add_log(TrustAnchorId::from_dotted("32473.1.0.1").ok()?, vec![ca])
        .ok()?;
    Some(w)
}

thread_local! {
    static WITNESS: RefCell<Option<Witness>> = RefCell::new(witness());
}

fuzz_target!(|data: &[u8]| {
    if let Ok(r) = AddCheckpointRequest::parse(data) {
        assert_eq!(r.encode().expect("re-encode"), data);
    }
    if let Ok(r) = SignSubtreeRequest::parse(data) {
        assert_eq!(r.encode().expect("re-encode"), data);
    }
    let _ = parse_conflict_body(data);
    let _ = parse_subtree_response(data);
    WITNESS.with(|w| {
        if let Some(w) = w.borrow_mut().as_mut() {
            let _ = w.add_checkpoint(data, 1_796_083_200);
            let _ = w.sign_subtree(data);
        }
    });
});
