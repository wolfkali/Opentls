//! Delegated Credentials (RFC 9345): `DelegatedCredential` and
//! `SignatureSchemeList` parsing; what parses re-encodes byte for byte.
#![no_main]

use libfuzzer_sys::fuzz_target;
use tls_proto::delegated_credential::{DelegatedCredential, parse_scheme_list};

fuzz_target!(|data: &[u8]| {
    if let Ok(dc) = DelegatedCredential::decode(data) {
        assert_eq!(dc.encode().ok().as_deref(), Some(data));
        let _ = dc.signed_content(tls_proto::delegated_credential::Role::Server, data);
    }
    let _ = parse_scheme_list(data);
});
