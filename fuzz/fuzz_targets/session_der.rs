//! Sessions saved in OpenSSL's `SSL_SESSION` format: bounded parsing, and
//! every accepted session re-encodes.
#![no_main]

use libfuzzer_sys::fuzz_target;
use tls_proto::ticket::StoredSession;

fuzz_target!(|data: &[u8]| {
    if let Ok((s, verify)) = StoredSession::from_der(data) {
        let der = s.to_der(verify).expect("accepted session cannot be re-encoded");
        StoredSession::from_der(der.expose_secret()).expect("re-encoding unreadable");
    }
});
