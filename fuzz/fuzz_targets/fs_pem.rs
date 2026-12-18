//! PEM envelopes and Base64 (standard and url): no panic, and what is
//! decoded re-encodes to an equivalent form.
#![no_main]

use formats_store::{base64, pem};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    for block in pem::iter(data).take(16) {
        let Ok(block) = block else { break };
        let _ = block.is_legacy_encrypted();
        let _ = block.decode_public();
        let _ = block.decode_secret();
    }
    if let Ok(v) = base64::decode_to_vec(data) {
        let again = base64::decode_to_vec(base64::encode_to_string(&v).as_bytes())
            .expect("own encoding unreadable");
        assert_eq!(again, v);
    }
    if let Ok(v) = base64::url_decode_to_vec(data) {
        // Canonical base64url: decoding is injective.
        assert_eq!(base64::url_encode_to_string(&v).as_bytes(), data);
    }
});
