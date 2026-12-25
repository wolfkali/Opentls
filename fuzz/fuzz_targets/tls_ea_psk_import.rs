//! Exported Authenticators (RFC 9261) and PSK importer (RFC 9258)
//! parsers: authenticator requests, `get_context` on authenticators, and
//! `ImportedIdentity` (strict decoding, re-encoding of what decodes) with
//! an importer store lookup.
#![no_main]

use libfuzzer_sys::fuzz_target;
use tls_proto::exported_auth::{AuthenticatorRequest, authenticator_context};
use tls_proto::psk::{ImportedIdentity, ImportedPskStore, ImporterPsk, PskStore};

fuzz_target!(|data: &[u8]| {
    let _ = AuthenticatorRequest::parse(data);
    let _ = authenticator_context(data);
    if let Ok(id) = ImportedIdentity::decode(data) {
        assert_eq!(id.encode().ok().as_deref(), Some(data));
    }
    if let Ok(imp) = ImporterPsk::new(
        b"fuzz",
        b"0123456789abcdef",
        crypto_core::digest::DigestAlgorithm::Sha256,
    ) {
        let store = ImportedPskStore::new().with_importer(imp);
        let _ = store.find_for(data, false);
        let _ = store.find_for(data, true);
    }
});
